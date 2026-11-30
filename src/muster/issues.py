"""Filing proposed issues: the only code in muster that writes to GitHub.

plan_issues is read-only. It turns a brief's proposed issues into exactly
what would be created (sanitized title, sanitized body ending in a hidden
marker) and looks for an open issue that already carries the marker or the
same title.

file_issues prints the plan. Only with yes=True does it run
`gh issue create`, one issue at a time, with the body on stdin and every
argument passed as its own argv entry (no shell). It never runs unattended
in v1: a person reads the dry run first.

The text being filed was drafted by a model that read untrusted repository
content, and it is filed under a person's name. The sanitizer is there so
the result cannot ping anyone, cannot hide characters, and reads like that
person's own writing.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from muster.gh import GHError, check_segment

if TYPE_CHECKING:
    from muster.gh import GH
    from muster.triage import Brief

PROMPT_PREFIX = "Prompt: "
TITLE_LIMIT = 200
CREATE_TIMEOUT_S = 60.0

_MARKER = re.compile(r"<!--\s*muster:[^>]*-->")

# Dashes that do not belong in text filed under a person's name:
# figure dash, en dash, em dash, horizontal bar.
_LINE_START_DASH = re.compile(r"(?m)^([ \t]*)[\u2012\u2013\u2014\u2015][ \t]*")
_TIGHT_SHORT_DASH = re.compile(r"(?<=[^\s,])[\u2012\u2013](?=\S)")  # 3-5, Monday-Friday
_ANY_DASH = re.compile(r"[ \t]*[\u2012\u2013\u2014\u2015][ \t]*")
_COMMA_RUN = re.compile(r",(?:[ \t]*,)+")

# C0 and C1 controls except newline and tab, plus the invisible format
# characters that can hide or reorder text (zero width, bidi overrides, BOM).
_CONTROL = re.compile(
    "[\u0000-\u0008\u000b-\u001f\u007f-\u009f"
    "\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]"
)
_LINE_SEPARATORS = re.compile("\r\n|\r|\u2028|\u2029|\u0085")

# GitHub treats @name as a mention when the @ does not follow a word
# character. actions/checkout@v4 and a@example.com are therefore not
# mentions and are left alone.
_MENTION = re.compile(r"(?<![\w`/.@])@([A-Za-z0-9][A-Za-z0-9-]*(?:/[A-Za-z0-9_-]+)?)")
_CODE_SPAN = re.compile(r"(`+[^`\n]*`+)")
_FENCE = re.compile(r"^\s{0,3}(```|~~~)")


@dataclass
class PlannedIssue:
    repo: str
    title: str
    body: str  # ends with the marker line
    marker: str  # <!-- muster:<sha1 of sorted finding ids, first 12> -->
    existing_url: str | None  # set when an open issue already carries the marker or the title


def marker_for(finding_ids: Iterable[str]) -> str:
    """The hidden dedupe marker: stable for the same set of findings in any
    order, so the same proposal on a later night finds the earlier issue."""
    joined = "\n".join(sorted(set(finding_ids)))
    digest = hashlib.sha1(joined.encode("utf-8"), usedforsecurity=False).hexdigest()[:12]
    return f"<!-- muster:{digest} -->"


def _replace_dashes(text: str) -> str:
    text = _LINE_START_DASH.sub(r"\1- ", text)  # a dash used as a bullet
    text = _TIGHT_SHORT_DASH.sub("-", text)  # ranges and compounds keep a hyphen
    text = _ANY_DASH.sub(", ", text)  # a dash used as punctuation becomes a comma
    text = _COMMA_RUN.sub(",", text)
    return re.sub(r", *(?=\n|$)", "", text)  # no comma left dangling at a line end


def _neutralize_mentions(text: str) -> str:
    """Put @mentions in backticks so a filed issue cannot ping anyone.
    Code spans and fenced blocks never notify, so they are left untouched."""
    out: list[str] = []
    fence: str | None = None
    for line in text.split("\n"):
        match = _FENCE.match(line)
        if match:
            if fence is None:
                fence = match.group(1)
            elif match.group(1) == fence:
                fence = None
            out.append(line)
            continue
        if fence is not None:
            out.append(line)
            continue
        parts = _CODE_SPAN.split(line)
        for index in range(0, len(parts), 2):  # odd parts are code spans
            parts[index] = _MENTION.sub(r"`@\1`", parts[index])
        out.append("".join(parts))
    return "\n".join(out)


def sanitize(text: str) -> str:
    """Make model-drafted text safe to file under a person's name.

    - en dashes, em dashes, figure dashes, and horizontal bars become a
      hyphen (in ranges like 3-5) or a comma and a space (as punctuation);
    - control and invisible format characters are removed (newline and tab
      stay; other line separators become newlines);
    - @mentions are wrapped in backticks so nobody is notified.

    Bare cross-references like #123 are left as they are. The function is
    idempotent: sanitizing twice changes nothing more.
    """
    text = _LINE_SEPARATORS.sub("\n", text)
    text = _CONTROL.sub("", text)
    text = _replace_dashes(text)
    return _neutralize_mentions(text)


def sanitize_title(title: str) -> str:
    """One line, sanitized, starting with "Prompt: "."""
    line = " ".join(sanitize(title).split())
    stem = line
    while stem.lower().startswith("prompt:"):
        stem = stem[len("prompt:") :].strip()
    return (PROMPT_PREFIX + stem)[:TITLE_LIMIT].rstrip()


def sanitize_body(body: str, marker: str) -> str:
    """The body as it will be filed: sanitized, with exactly one marker, last."""
    text = _MARKER.sub("", body)  # a marker in drafted text is never ours
    text = sanitize(text).strip()
    return f"{text}\n\n{marker}\n"


def _open_issues(gh: GH, repo: str) -> list[dict[str, Any]]:
    """Open issues only: the endpoint also returns pull requests."""
    rows = gh.repo_paged(repo, "issues", {"state": "open"}, limit=1000)
    return [row for row in rows if isinstance(row, dict) and "pull_request" not in row]


def plan_issues(brief: Brief, gh: GH) -> list[PlannedIssue]:
    """What filing this brief's proposals would create. Reads only.

    Raises GHError for an unsafe repo name, or when a repo's open issues
    cannot be listed: without that list there is no way to know whether the
    issue already exists, and a duplicate under someone's name is worse
    than no issue.
    """
    planned: list[PlannedIssue] = []
    cache: dict[str, list[dict[str, Any]]] = {}
    seen: set[tuple[str, str]] = set()
    for proposal in brief.proposed_issues:
        repo = check_segment(proposal.repo, "repo")
        marker = marker_for(proposal.finding_ids)
        title = sanitize_title(proposal.title)
        if title == PROMPT_PREFIX.strip() or (repo, marker) in seen:
            continue  # nothing to say, or the same proposal twice in one brief
        seen.add((repo, marker))
        if repo not in cache:
            cache[repo] = _open_issues(gh, repo)
        existing_url = None
        for issue in cache[repo]:
            same_marker = marker in str(issue.get("body") or "")
            same_title = str(issue.get("title") or "").strip().casefold() == title.casefold()
            if same_marker or same_title:
                existing_url = str(issue.get("html_url") or issue.get("url") or "") or None
                if existing_url:
                    break
        planned.append(
            PlannedIssue(
                repo=repo,
                title=title,
                body=sanitize_body(proposal.body, marker),
                marker=marker,
                existing_url=existing_url,
            )
        )
    return planned


def _created_url(stdout: str) -> str | None:
    for line in reversed(stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("https://"):
            return line
    return None


def file_issues(
    planned: list[PlannedIssue],
    owner: str,
    *,
    yes: bool,
    runner: Callable[..., Any] = subprocess.run,
) -> list[str]:
    """Print the plan; with yes=True, create the issues that do not exist.

    Returns the URLs of the issues created (always empty for a dry run).
    Creation stops at the first failure, which is reported on stderr along
    with how many were left untried. Raises GHError before doing anything
    if an owner, repo, or title is not one muster would have produced.
    """
    check_segment(owner, "owner")
    for issue in planned:
        check_segment(issue.repo, "repo")
        if not issue.title.startswith(PROMPT_PREFIX) or "\n" in issue.title:
            raise GHError(f"refusing to file an issue whose title is not a prompt: {issue.title!r}")
        if not issue.body.rstrip().endswith(issue.marker):
            raise GHError(f"refusing to file {issue.title!r}: the body does not end with its marker")

    urls: list[str] = []
    todo = [issue for issue in planned if not issue.existing_url]
    for number, issue in enumerate(planned, start=1):
        target = f"{owner}/{issue.repo}"
        print(f"--- {number} of {len(planned)}: {target}")
        print(f"title: {issue.title}")
        if issue.existing_url:
            print(f"skip: already open at {issue.existing_url}")
            print()
            continue
        if not yes:
            print(f"would create this issue in {target} (dry run):")
            print(issue.body)
            continue

        print("creating:")
        print(issue.body)
        cmd = [
            "gh",
            "issue",
            "create",
            "--repo",
            target,
            "--title",
            issue.title,
            "--body-file",
            "-",
        ]
        failure = None
        url = None
        try:
            proc = runner(
                cmd,
                input=issue.body,
                capture_output=True,
                text=True,
                timeout=CREATE_TIMEOUT_S,
                check=False,
            )
        except FileNotFoundError:
            failure = "gh CLI not found on PATH"
        except subprocess.TimeoutExpired:
            failure = f"gh timed out after {CREATE_TIMEOUT_S:.0f}s; check whether the issue exists"
        else:
            if proc.returncode != 0:
                lines = str(proc.stderr or "").strip().splitlines()
                failure = (lines[0] if lines else f"gh exited with status {proc.returncode}")[:300]
            else:
                url = _created_url(str(proc.stdout or ""))
                if url is None:
                    failure = "gh reported success but printed no issue URL; check the repo"
        if failure:
            left = len(todo) - len(urls) - 1
            print(
                f"muster: creating the issue in {target} failed: {failure}."
                f" Stopped; {len(urls)} created, {left} not attempted.",
                file=sys.stderr,
            )
            break
        urls.append(url)
        print(f"created: {url}")
        print()
    return urls
