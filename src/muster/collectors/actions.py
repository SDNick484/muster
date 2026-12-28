"""Workflow hardening: what the files under .github/workflows actually do.

Reads every `.github/workflows/*.yml|yaml` on the default branch, plus
README.md for the claim check. One directory listing, one call per workflow
file, and one for the README; a handful more (Makefile, tox.ini, a script)
only when a README claim cannot be confirmed from the workflows alone.

Findings (key, severity):

  unpinned-actions            medium  Third-party `uses:` not pinned to a full
                                      40-hex commit SHA. One finding per repo;
                                      the distinct references and the workflows
                                      using them are in evidence. Local `./`
                                      actions, `docker://` with a digest, the
                                      trusted owners, and the fleet owner's own
                                      actions are fine by tag.
  missing-permissions         low     Workflows with no top-level
                                      `permissions:` and at least one job
                                      without its own. One finding per repo.
  pr-target-checkout/<file>   high    `pull_request_target` plus an
                                      actions/checkout whose `ref` is the PR
                                      head.
  script-injection/<file>     high    Attacker-controlled event text (PR or
                                      issue title and body, comment body, head
                                      ref) interpolated straight into a `run:`
                                      script or a github-script body.
  secrets-in-run/<file>       medium  `${{ secrets.X }}` interpolated straight
                                      into a `run:` script instead of going
                                      through `env:`.
  unparseable/<file>          low     The workflow is not valid YAML, or not a
                                      mapping.

Errors. A workflow file that cannot be read (GitHub refused it, its name is
not one muster will request, it is over MAX_WORKFLOW_BYTES) is a ctx.error
scoped to that file's keys (`<kind>/<file>` for each per-file kind) and, when
this run did not report them, to the two per-repo roll-ups. The repo's other
workflows are still analyzed. Anything that keeps the claim check from being
sure (README unreadable or over MAX_TEXT_BYTES, a delegated file unreadable,
an unread workflow) is a ctx.error scoped to `claim`. Error messages never
contain the file name; the check does.
  claim/<tool>                low     README.md says CI runs the tool, and
                                      nothing the workflows run mentions it.

Thresholds (ctx.threshold):

  actions_trusted_owners  ["actions", "github"]
      Owners whose actions may be referenced by tag. The fleet owner is
      always trusted in addition to these.
  actions_claim_tools     ["pip-audit", "ruff", "mypy", "pytest"]
      Tools the claim check looks for.

The claim check is deliberately conservative. A README line counts as a claim
only when it names the tool and also CI, GitHub Actions, or "on every push"
(or sits under a heading that does), is not inside a code fence, and is not
negated. Before reporting, files the workflows delegate to (Makefile,
tox.ini, noxfile.py, pre-commit config, package scripts, repo-local scripts)
are searched too, and repos that call reusable workflows from another repo
are skipped because the tool may run there.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import quote

import yaml

from muster.collectors import Context
from muster.gh import GHError, check_repo_path
from muster.models import Finding, Repo

NAME = "actions"

WORKFLOW_DIR = ".github/workflows"
DEFAULT_TRUSTED_OWNERS = ("actions", "github")
DEFAULT_CLAIM_TOOLS = ("pip-audit", "ruff", "mypy", "pytest")
# Real workflows are a few kB (the largest in a 45-repo fleet was 26 kB), and
# PyYAML needs about three seconds per MB on hostile input, so both caps are
# tight: the worst a repo can cost is well under a minute of parsing.
MAX_WORKFLOW_BYTES = 200_000
MAX_WORKFLOW_FILES = 50
MAX_TEXT_BYTES = 2_000_000  # README.md and files the workflows delegate to
MAX_INDIRECT_FILES = 6
# Past this many unreadable workflow files in one repo, one error for the
# whole repo says it better than a list.
MAX_UNREAD_WORKFLOWS = 3
PER_FILE_KEYS = ("pr-target-checkout", "script-injection", "secrets-in-run", "unparseable")

_SHA = re.compile(r"^[0-9a-f]{40}$")
_SECRET = re.compile(r"\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)")
_UNTRUSTED = re.compile(
    r"\bgithub\.(?:head_ref\b"
    r"|event\.(?:issue\.(?:title|body)"
    r"|pull_request\.(?:title|body|head\.ref|head\.label)"
    r"|comment\.body|review\.body|review_comment\.body"
    r"|discussion\.(?:title|body)"
    r"|head_commit\.message|workflow_run\.head_branch)\b)"
)
_PR_HEAD_REF = re.compile(
    r"github\.event\.pull_request\.head\.|github\.head_ref\b"
    r"|refs/pull/|github\.event\.(?:pull_request\.)?number\b"
)

_STRONG_CI = re.compile(
    r"\bCI\b|\bcontinuous integration\b|\bgithub actions?\b|\.github/workflows"
    r"|\bon (?:every|each) (?:push|commit|pr|pull request)\b",
    re.IGNORECASE,
)
_WEAK_CI = re.compile(r"\bworkflows?\b", re.IGNORECASE)
_LOCAL = re.compile(r"\blocal(?:ly)?\b", re.IGNORECASE)
_NEGATED = re.compile(
    r"\b(?:not|no|never|without|todo|planned|eventually|soon|isn't|doesn't|don't|won't)\b",
    re.IGNORECASE,
)
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.*)$")
_FENCE = re.compile(r"^\s*(?:```|~~~)")

# What a workflow can delegate to, and where that delegation is defined.
_INDIRECT = (
    (re.compile(r"\bmake\b"), ("Makefile",)),
    (re.compile(r"\bpre-commit\b"), (".pre-commit-config.yaml",)),
    (re.compile(r"\btox\b"), ("tox.ini", "pyproject.toml")),
    (re.compile(r"\bnox\b"), ("noxfile.py",)),
    (re.compile(r"\bjust\b"), ("justfile",)),
    (re.compile(r"\b(?:poe|hatch|pdm|task)\b"), ("pyproject.toml",)),
    (re.compile(r"\b(?:npm|pnpm|yarn)\b"), ("package.json",)),
)
_SCRIPT_PATH = re.compile(
    r"(?:^|[\s\"'=(])(?:\./)?((?:scripts?|tools|ci|bin|\.github/scripts)/[\w./-]+\.(?:sh|py))"
)


# -- parsing -----------------------------------------------------------------


def _triggers(doc: dict[Any, Any]) -> set[str]:
    """Event names a workflow runs on. PyYAML reads the bare key `on` as True."""
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(item) for item in on}
    if isinstance(on, dict):
        return {str(key) for key in on}
    return set()


def _jobs(doc: dict[Any, Any]) -> dict[str, dict[Any, Any]]:
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return {}
    return {str(name): job for name, job in jobs.items() if isinstance(job, dict)}


def _steps(job: dict[Any, Any]) -> list[dict[Any, Any]]:
    steps = job.get("steps")
    if not isinstance(steps, list):
        return []
    return [step for step in steps if isinstance(step, dict)]


def uses_in(doc: dict[Any, Any]) -> list[str]:
    """Every `uses:` in the workflow: steps and reusable-workflow jobs."""
    found: list[str] = []
    for job in _jobs(doc).values():
        if isinstance(job.get("uses"), str):
            found.append(job["uses"].strip())
        for step in _steps(job):
            if isinstance(step.get("uses"), str):
                found.append(step["uses"].strip())
    return found


def _script_bodies(doc: dict[Any, Any]) -> list[str]:
    """Text that a shell or github-script will execute."""
    bodies: list[str] = []
    for job in _jobs(doc).values():
        for step in _steps(job):
            run = step.get("run")
            if isinstance(run, str):
                bodies.append(run)
            uses = step.get("uses")
            with_ = step.get("with")
            if (
                isinstance(uses, str)
                and uses.lower().startswith("actions/github-script@")
                and isinstance(with_, dict)
                and isinstance(with_.get("script"), str)
            ):
                bodies.append(with_["script"])
    return bodies


def is_pinned(uses: str, trusted_owners: set[str]) -> bool:
    """True when a `uses:` reference cannot change underneath the workflow,
    or belongs to an owner trusted to be referenced by tag."""
    if uses.startswith(("./", "../")):
        return True
    if uses.startswith("docker://"):
        return "@sha256:" in uses
    target, sep, ref = uses.partition("@")
    if not sep:
        return False
    if target.split("/", 1)[0].lower() in trusted_owners:
        return True
    return bool(_SHA.match(ref))


def _is_external_reusable(uses: str) -> bool:
    return not uses.startswith("./") and "/.github/workflows/" in uses


def lacks_permissions(doc: dict[Any, Any]) -> bool:
    if "permissions" in doc:
        return False
    jobs = _jobs(doc)
    return bool(jobs) and any("permissions" not in job for job in jobs.values())


def _pr_target_checkout(doc: dict[Any, Any]) -> list[str]:
    """Refs of checkout steps that pull PR code into a pull_request_target run."""
    if "pull_request_target" not in _triggers(doc):
        return []
    refs: list[str] = []
    for job in _jobs(doc).values():
        for step in _steps(job):
            uses = step.get("uses")
            with_ = step.get("with")
            if not isinstance(uses, str) or not uses.lower().startswith("actions/checkout@"):
                continue
            ref = with_.get("ref") if isinstance(with_, dict) else None
            if isinstance(ref, str) and _PR_HEAD_REF.search(ref):
                refs.append(ref.strip())
    return refs


def _expressions(body: str) -> list[str]:
    """The text inside each `${{ ... }}` of a script, in order.

    A plain scan, linear in the size of the script: a regular expression
    with a lazy match re-reads the rest of the text for every unclosed
    `${{`, and a script made of nothing else took minutes. An opener with no
    `}}` before the next opener still counts when a `}}` follows later,
    because the runner would read on to it.
    """
    parts = body.split("${{")[1:]
    found: list[str] = []
    closes_later = False
    for part in reversed(parts):
        end = part.find("}}")
        if end >= 0:
            found.append(part[:end])
            closes_later = True
        elif closes_later:
            found.append(part)
    found.reverse()
    return found


def _secrets_in_run(doc: dict[Any, Any]) -> list[str]:
    names: set[str] = set()
    for body in _script_bodies(doc):
        for expr in _expressions(body):
            names.update(_SECRET.findall(expr))
    return sorted(names)


def _injections(doc: dict[Any, Any]) -> list[str]:
    fields: set[str] = set()
    for body in _script_bodies(doc):
        for expr in _expressions(body):
            fields.update(match.group(0) for match in _UNTRUSTED.finditer(expr))
    return sorted(fields)


def _strip_comments(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


# -- claim check -------------------------------------------------------------


def _tool_pattern(tool: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![\w-]){re.escape(tool)}(?![\w])", re.IGNORECASE)


def find_claims(readme: str, tools: list[str]) -> dict[str, tuple[int, str]]:
    """tool -> (line number, line) for the first README line claiming CI runs it."""
    claims: dict[str, tuple[int, str]] = {}
    patterns = {tool: _tool_pattern(tool) for tool in tools}
    in_fence = False
    heading_is_ci = False
    for number, line in enumerate(readme.splitlines(), start=1):
        if _FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        heading = _HEADING.match(line)
        if heading:
            heading_is_ci = bool(_STRONG_CI.search(heading.group(1)))
        if _NEGATED.search(line):
            continue
        local = bool(_LOCAL.search(line))
        strong = bool(_STRONG_CI.search(line))
        weak = bool(_WEAK_CI.search(line)) and not local
        under_ci_heading = heading_is_ci and not heading and not local
        if not (strong or weak or under_ci_heading):
            continue
        for tool, pattern in patterns.items():
            if tool not in claims and pattern.search(line):
                claims[tool] = (number, line.strip()[:240])
    return claims


def _indirect_paths(workflow_text: str) -> list[str]:
    paths: list[str] = []
    for pattern, candidates in _INDIRECT:
        if pattern.search(workflow_text):
            paths.extend(candidates)
    paths.extend(_SCRIPT_PATH.findall(workflow_text))
    seen: list[str] = []
    for path in paths:
        if path not in seen:
            seen.append(path)
    return seen[:MAX_INDIRECT_FILES]


# -- per repo ----------------------------------------------------------------


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def _collect_repo(ctx: Context, repo: Repo) -> list[Finding]:
    gh = ctx.gh
    name = repo.name
    base = ctx.repo_url(name)
    tree_url = f"{base}/tree/{repo.default_branch}/{WORKFLOW_DIR}"

    def blob(file: str) -> str:
        # A file name is its author's text: encoded, it stays a path segment.
        return f"{base}/blob/{repo.default_branch}/{WORKFLOW_DIR}/{quote(file, safe='')}"

    def finding(key: str, severity: str, title: str, detail: str, evidence: dict, url: str):
        return Finding(NAME, name, key, severity, title, detail, evidence, url)

    trusted = {
        str(o).lower() for o in ctx.threshold("actions_trusted_owners", DEFAULT_TRUSTED_OWNERS)
    }
    trusted.add(ctx.owner.lower())
    tools = [str(t) for t in ctx.threshold("actions_claim_tools", DEFAULT_CLAIM_TOOLS)]

    files = sorted(
        entry for entry in gh.ls(name, WORKFLOW_DIR) if entry.lower().endswith((".yml", ".yaml"))
    )
    findings: list[Finding] = []
    texts: dict[str, str] = {}
    unpinned: dict[str, set[str]] = {}
    no_permissions: list[str] = []
    external_reusable = False
    # (file, why): workflows that exist and were not analyzed. One of them
    # must never cost the repo its other workflows' findings, and its name
    # (which its author chose) stays out of the message.
    unread: list[tuple[str, str]] = []

    for file in files[MAX_WORKFLOW_FILES:]:
        unread.append((file, f"not read: the repo has more than {MAX_WORKFLOW_FILES} workflows"))
    for file in files[:MAX_WORKFLOW_FILES]:
        try:
            text = gh.file(name, f"{WORKFLOW_DIR}/{file}")
        except GHError as exc:
            unread.append((file, f"a workflow file could not be read: {exc}"))
            continue
        if text is None:
            continue
        if len(text) > MAX_WORKFLOW_BYTES:
            unread.append(
                (file, f"a workflow file is over {MAX_WORKFLOW_BYTES} bytes and was not parsed")
            )
            continue
        texts[file] = text
        doc: Any = None
        problem = ""
        try:
            doc = yaml.safe_load(text)
        except (yaml.YAMLError, RecursionError, ValueError) as exc:
            problem = type(exc).__name__
        if not isinstance(doc, dict):
            findings.append(
                finding(
                    f"unparseable/{file}",
                    "low",
                    f"Workflow {file} does not parse",
                    "The file is not a YAML mapping, so GitHub cannot run it and "
                    "none of the hardening checks could be applied to it.",
                    {"workflow": file, "problem": problem or "not a mapping"},
                    blob(file),
                )
            )
            continue

        for uses in uses_in(doc):
            if _is_external_reusable(uses):
                external_reusable = True
            if not is_pinned(uses, trusted):
                unpinned.setdefault(uses, set()).add(file)

        if lacks_permissions(doc):
            no_permissions.append(file)

        refs = _pr_target_checkout(doc)
        if refs:
            findings.append(
                finding(
                    f"pr-target-checkout/{file}",
                    "high",
                    f"{file} runs on pull_request_target and checks out the PR head",
                    "pull_request_target runs with the base repository's secrets and a "
                    "write token. Checking out the pull request's code there lets a "
                    "fork run its own code with those privileges.",
                    {"workflow": file, "checkout_refs": sorted(set(refs))},
                    blob(file),
                )
            )

        fields = _injections(doc)
        if fields:
            findings.append(
                finding(
                    f"script-injection/{file}",
                    "high",
                    f"{file} interpolates untrusted event text into a script",
                    "Text an outsider controls is expanded into the script before it "
                    "runs, so a crafted title, body, or branch name can execute "
                    "commands. Pass it through env: and quote the variable instead.",
                    {"workflow": file, "fields": fields},
                    blob(file),
                )
            )

        secrets = _secrets_in_run(doc)
        if secrets:
            findings.append(
                finding(
                    f"secrets-in-run/{file}",
                    "medium",
                    f"{file} interpolates secrets directly into run: scripts",
                    "A secret expanded into the script text can leak through shell "
                    "tracing or error output, and breaks on quotes. Pass it through "
                    "env: instead.",
                    {"workflow": file, "secrets": secrets},
                    blob(file),
                )
            )

    if unpinned:
        refs_sorted = sorted(unpinned)
        findings.append(
            finding(
                "unpinned-actions",
                "medium",
                f"{_plural(len(refs_sorted), 'third-party action')} not pinned to a commit SHA",
                "A tag or branch can be moved by whoever controls the action's "
                "repository. Referenced by tag or branch: "
                + ", ".join(refs_sorted[:6])
                + (", and more." if len(refs_sorted) > 6 else "."),
                {
                    "actions": [
                        {"uses": ref, "workflows": sorted(unpinned[ref])} for ref in refs_sorted
                    ]
                },
                tree_url,
            )
        )

    if no_permissions:
        findings.append(
            finding(
                "missing-permissions",
                "low",
                f"{_plural(len(no_permissions), 'workflow')} without a permissions: block",
                "With no permissions: at the workflow level or on every job, the "
                "token gets the repository default, which may be read and write. "
                "Affected: "
                + ", ".join(no_permissions[:8])
                + (", and more." if len(no_permissions) > 8 else "."),
                {"workflows": no_permissions},
                tree_url,
            )
        )

    findings.extend(_claim_findings(ctx, repo, tools, texts, external_reusable, bool(unread)))
    _report_unread(ctx, name, unread, {finding.key for finding in findings})
    return findings


def _report_unread(ctx: Context, repo: str, unread: list[tuple[str, str]], emitted: set[str]) -> None:
    """Say which checks an unanalyzed workflow file leaves open.

    Scoped, so the findings of the repo's other workflows are reported and
    can resolve as usual: the per-file keys of each unread file, and the two
    per-repo roll-ups when this run did not report them (a roll-up that is
    reported stays open anyway; one that is absent might only be absent
    because of the file that was not read).
    """
    if not unread:
        return
    if len(unread) > MAX_UNREAD_WORKFLOWS:
        ctx.error(
            NAME,
            repo,
            f"{len(unread)} workflow files were not analyzed ({unread[0][1]}); findings shown"
            " for this repo cover the others only",
        )
        return
    for file, why in unread:
        for key in PER_FILE_KEYS:
            ctx.error(NAME, repo, why, check=f"{key}/{file}")
    for key in ("unpinned-actions", "missing-permissions"):
        if key not in emitted:
            ctx.error(
                NAME,
                repo,
                f"{_plural(len(unread), 'workflow file')} not analyzed, so this check is"
                f" incomplete ({unread[0][1]})",
                check=key,
            )


def _claim_findings(
    ctx: Context,
    repo: Repo,
    tools: list[str],
    texts: dict[str, str],
    external_reusable: bool,
    incomplete: bool = False,
) -> list[Finding]:
    """README claims no workflow backs up. Anything that keeps the check
    from being sure is a ctx.error scoped to `claim`, never a guess, and
    never a reason to lose the repo's other findings."""

    def unsure(why: str) -> list[Finding]:
        ctx.error(NAME, repo.name, why, check="claim")
        return []

    if external_reusable or not tools:
        return []
    try:
        readme = ctx.gh.file(repo.name, "README.md")
    except GHError as exc:
        return unsure(f"README.md could not be read: {exc}")
    if not readme:
        return []
    if len(readme) > MAX_TEXT_BYTES:
        return unsure(f"README.md is over {MAX_TEXT_BYTES} bytes and was not searched for claims")
    claims = find_claims(readme, tools)
    if not claims:
        return []

    haystack = "\n".join(_strip_comments(text) for text in texts.values())
    unmet = {t: c for t, c in claims.items() if not _tool_pattern(t).search(haystack)}
    searched: list[str] = []
    if unmet and texts:
        # The workflows may delegate: `make check`, `tox`, `scripts/ci.sh`.
        for path in _indirect_paths(haystack):
            try:
                check_repo_path(path)
            except GHError:
                continue  # `scripts/../x.sh` and the like: not a path to fetch
            try:
                extra = ctx.gh.file(repo.name, path)
            except GHError as exc:
                return unsure(f"a file the workflows delegate to could not be read: {exc}")
            if extra is None:
                continue
            if len(extra) > MAX_TEXT_BYTES:
                return unsure(
                    f"a file the workflows delegate to is over {MAX_TEXT_BYTES} bytes and was"
                    " not searched"
                )
            searched.append(path)
            unmet = {t: c for t, c in unmet.items() if not _tool_pattern(t).search(extra)}
            if not unmet:
                break

    if unmet and incomplete:
        return unsure("a workflow file was not analyzed, so README claims could not be confirmed")

    base = ctx.repo_url(repo.name)
    findings: list[Finding] = []
    for tool, (line_number, line) in sorted(unmet.items()):
        where = "no workflow runs it" if texts else "the repo has no workflows"
        findings.append(
            Finding(
                NAME,
                repo.name,
                f"claim/{tool}",
                "low",
                f"README says CI runs {tool}, but {where}",
                f"README.md line {line_number} reads: {line}",
                {
                    "tool": tool,
                    "readme_line": line,
                    "readme_line_number": line_number,
                    "workflows": sorted(texts),
                    "also_searched": searched,
                },
                f"{base}/blob/{repo.default_branch}/README.md",
            )
        )
    return findings


def collect(ctx: Context) -> list[Finding]:
    def one(repo: Repo) -> list[Finding]:
        try:
            return _collect_repo(ctx, repo)
        except Exception as exc:  # noqa: BLE001 - one repo must not lose the rest
            ctx.error(NAME, repo.name, f"{type(exc).__name__}: {exc}")
            return []

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=max(1, min(ctx.config.workers, 8))) as pool:
        for result in pool.map(one, ctx.repos):
            findings.extend(result)
    return findings
