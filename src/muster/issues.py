"""Filing proposed issues: the only code in muster that writes to GitHub.

plan_issues is read-only. It turns drafted prompts (muster.prompts) into exactly
what would be created (sanitized title, sanitized body ending in a hidden
marker) and looks for an open issue that already carries the marker or the
same title.

file_issues prints the plan. Only with yes=True does it run
`gh issue create`, one issue at a time, with the body on stdin and every
argument passed as its own argv entry (no shell). It never runs unattended
in v1: a person reads the dry run first, and the CLI only passes yes=True
for the plan whose digest that person gives back (see plan_digest).

The text being filed carries names and versions that came from repositories
and advisories, and it is filed under a person's name. The sanitizer is there so
the result cannot ping anyone, cannot fetch or link anything outside a
short allowlist, cannot leave a reference on a stranger's issue, cannot
hide text from the person reading the rendered issue, and reads like that
person's own writing. plan_issues adds the one check the sanitizer cannot:
a draft for a public repo that names a private one is blocked.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from muster.gh import GHError, check_segment
from muster.openwork import OpenWork
from muster.text import ZWSP, issue_link_allowed, log_line, neutralize_at

if TYPE_CHECKING:
    from muster.gh import GH
    from muster.models import Repo
    from muster.prompts import ProposedIssue

PROMPT_PREFIX = "Prompt: "
TITLE_LIMIT = 200
BODY_LIMIT = 20_000
CREATE_TIMEOUT_S = 60.0
DIGEST_CHARS = 16
WORKERS = 8  # repos checked for open work at once
ISSUES_OFF = "issues are turned off in this repo"
# Rounds of removal before the neutralizers run. Each round can expose
# something the last one built (`<<b>img>` leaves `<img>`); text nested
# deeper than this is still neutralized, just not tidied.
STRIP_ROUNDS = 50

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

# Elements GitHub renders (or strips, hiding their content's markup). Tags
# with these names are removed and their text kept. This list is cosmetic:
# every `<` that could still open a tag is broken afterwards, whatever the
# name, so a tag missing from it shows as literal text instead of rendering.
_HTML_ELEMENTS = frozenset(
    ["a", "abbr", "address", "area", "article", "aside", "audio", "b", "base", "bdi", "bdo", "blockquote", "body", "br", "button", "canvas", "caption", "center", "cite", "code", "col", "colgroup", "data", "datalist", "dd", "del", "details", "dfn", "dialog", "div", "dl", "dt", "em", "embed", "fieldset", "figcaption", "figure", "font", "footer", "form", "frame", "frameset", "h1", "h2", "h3", "h4", "h5", "h6", "head", "header", "hgroup", "hr", "html", "i", "iframe", "img", "input", "ins", "kbd", "label", "legend", "li", "link", "main", "map", "mark", "marquee", "menu", "meta", "meter", "nav", "noscript", "object", "ol", "optgroup", "option", "output", "p", "param", "picture", "pre", "progress", "q", "rp", "rt", "ruby", "s", "samp", "script", "section", "select", "slot", "small", "source", "span", "strike", "strong", "style", "sub", "summary", "sup", "svg", "table", "tbody", "td", "template", "textarea", "tfoot", "th", "thead", "time", "title", "tr", "track", "tt", "u", "ul", "var", "video", "wbr"]
)
_TAG = re.compile(r"</?([A-Za-z][A-Za-z0-9-]*)\b[^<>]*>")
_INLINE_LINK = re.compile(
    r"(!?)\[([^\[\]\n]*)\]"
    r"\(\s*<?([^\s()<>]*)>?(?:\s+(?:\"[^\"\n]*\"|'[^'\n]*'|\([^()\n]*\)))?\s*\)"
)
_LEAVES_THE_REPO = re.compile(
    r"(?i)(?:[a-z][a-z0-9+.-]*://|//|www\.|(?:mailto|tel|sms|data|javascript|vbscript|file|xmpp):)"
)
# A URL as GitHub's autolinker sees it: everything up to whitespace or `<`.
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s<]*")
_URL_TAIL = ".,;:!?*_~'\")"
_WWW = re.compile(r"(?i)www(?=\.)")
_TAG_OPENER = re.compile(r"<(?=[A-Za-z/!?])")
_ENTITY = re.compile(r"&(?=#|[A-Za-z][A-Za-z0-9]{0,31};)")
_ISSUE_NUMBER = re.compile(r"#(?=\d)")
_REPO_BEFORE = re.compile(r"([A-Za-z0-9_.-]{1,100})/[A-Za-z0-9_.-]{1,100}\Z")
_RENDERED_FENCE = re.compile(r"(?i)(`{3,}|~{3,})([ \t]*)(?=mermaid|geojson|topojson|stl|math)")
# `owner/action@v4`, `owner/action/path@<40 hex>`: the one place an `@` is
# left as typed. See _neutralize_mentions for why this cannot ping anyone
# an attacker picks.
_PINNED_USES = re.compile(
    r"(?<![\w./@-])[A-Za-z0-9][\w.-]*(?:/[\w.-]+)+(?<=[A-Za-z0-9])"
    r"@(?:[0-9a-f]{40}|v?\d+(?:\.\d+){0,3})(?![\w@-])"
)


@dataclass
class PlannedIssue:
    repo: str
    title: str
    body: str  # ends with the marker line
    marker: str  # <!-- muster:<sha1 of the draft's key, first 12> -->
    existing_url: str | None  # set when an open issue already carries the marker or the title
    visibility: str = "unknown"  # of the target repo: "public", "private", or "unknown"
    blocked: str | None = None  # why this issue will not be filed, when it will not
    done: str | None = None  # why there is nothing left to file (see muster.openwork)
    overlaps: tuple[str, ...] = ()  # open pull requests that change the same files

    @property
    def to_create(self) -> bool:
        return not (self.existing_url or self.blocked or self.done)


def marker_for(key: str) -> str:
    """The hidden dedupe marker. It comes from the piece of work, not from the
    findings behind it, so one more advisory does not open a second issue."""
    digest = hashlib.sha1(key.encode("utf-8"), usedforsecurity=False).hexdigest()[:12]
    return f"<!-- muster:{digest} -->"


def _replace_dashes(text: str) -> str:
    text = _LINE_START_DASH.sub(r"\1- ", text)  # a dash used as a bullet
    text = _TIGHT_SHORT_DASH.sub("-", text)  # ranges and compounds keep a hyphen
    text = _ANY_DASH.sub(", ", text)  # a dash used as punctuation becomes a comma
    text = _COMMA_RUN.sub(",", text)
    return re.sub(r", *(?=\n|$)", "", text)  # no comma left dangling at a line end


def _strip_comments(text: str) -> str:
    """Remove every `<!-- ... -->`. A plain scan: linear, whatever the input.

    An opener with no closer is left for the neutralizers, which make it
    literal text. Either way nothing stays invisible on the rendered issue
    while still being read by whoever (or whatever) works it.
    """
    out: list[str] = []
    pos = 0
    while True:
        start = text.find("<!--", pos)
        end = text.find("-->", start + 4) if start >= 0 else -1
        if end < 0:
            out.append(text[pos:])
            return "".join(out)
        out.append(text[pos:start])
        pos = end + 3


def _strip_tags(text: str) -> str:
    """Remove tags of real HTML elements, keeping what is between them."""
    return _TAG.sub(lambda m: "" if m.group(1).lower() in _HTML_ELEMENTS else m.group(0), text)


def _unlink(text: str, owner: str | None) -> str:
    """Images become their alt text. A link that leaves the repo becomes
    "text (url)" when the URL is allowed and just its text when it is not.

    `[text](relative/path)` is left alone here: it cannot leave github.com,
    and code like `handlers[name](arg)` has the same shape. The `](` is
    broken afterwards in any case, so nothing this function leaves is live.
    """

    def replace(match: re.Match[str]) -> str:
        bang, label, target = match.groups()
        if bang:
            return label
        if not _LEAVES_THE_REPO.match(target):
            return match.group(0)
        return f"{label} ({target})" if issue_link_allowed(target, owner) else label

    return _INLINE_LINK.sub(replace, text)


def _defang_urls(text: str, owner: str | None) -> str:
    """Keep allowed URLs as they are; stop every other one from linking.

    GitHub links bare URLs and `www.` hosts on its own. A link to someone
    else's issue or pull request also leaves a cross-reference there. The
    URL stays readable; a zero-width space keeps it from being one.
    """
    def no_www(piece: str) -> str:
        return _WWW.sub(lambda m: m.group(0) + ZWSP, piece)

    out: list[str] = []
    pos = 0
    for match in _URL.finditer(text):
        out.append(no_www(text[pos : match.start()]))
        url = match.group(0)
        if issue_link_allowed(url.rstrip(_URL_TAIL), owner):
            out.append(url)
        else:
            out.append(no_www(url.replace("://", ":" + ZWSP + "//")))
        pos = match.end()
    out.append(no_www(text[pos:]))
    return "".join(out)


def _break_cross_references(text: str, owner: str | None) -> str:
    """`other/repo#12` must not link; `#12` and the fleet's own repos may."""

    def replace(match: re.Match[str]) -> str:
        before = _REPO_BEFORE.search(text, max(0, match.start() - 201), match.start())
        if before is None or (owner and before.group(1).lower() == owner.lower()):
            return "#"
        return "#" + ZWSP

    return _ISSUE_NUMBER.sub(replace, text)


def _neutralize_mentions(text: str) -> str:
    """A zero-width space after every `@`, as the brief's Markdown does.

    No exemption for code: what GitHub will treat as code cannot be known
    without being GitHub's parser, and every earlier bypass was a way to
    look like code to muster and not to GitHub.

    One token is left as typed: `owner/action@v4` or `...@<40 hex>`, with a
    letter or digit right before the `@`. A coding agent copies that line
    into a workflow, where an invisible character after the `@` is a broken
    ref. It is safe to leave because (1) GitHub does not start a mention
    after a word character, and no Markdown construct can end between that
    character and the `@` without a delimiter of its own, and (2) even if a
    later GitHub filter did split the text there, the name after the `@`
    must look like a version or a full commit hash, so it cannot be a
    person of the attacker's choosing.
    """
    out: list[str] = []
    pos = 0
    for match in _PINNED_USES.finditer(text):
        out.append(neutralize_at(text[pos : match.start()]))
        out.append(match.group(0))
        pos = match.end()
    out.append(neutralize_at(text[pos:]))
    return "".join(out)


def sanitize(text: str, owner: str | None = None) -> str:
    """Make drafted text safe to file under a person's name.

    Parts of a draft come from repositories and advisories, so all of it is
    treated as hostile. This does not parse Markdown. It removes what must not be
    there, then breaks, everywhere, every character sequence GitHub could
    act on, with a zero-width space that a reader does not see:

    - control and invisible format characters are removed (newline and tab
      stay; other line separators become newlines);
    - en dashes, em dashes, figure dashes, and horizontal bars become a
      hyphen (in ranges like 3-5) or a comma and a space (as punctuation);
    - HTML comments are removed, tags of HTML elements are removed and
      their text kept, images become their alt text, and links become
      "text (url)" for an allowed URL (see muster.text.issue_link_allowed;
      `owner` is the fleet owner) or just the text;
    - then no `<` can open a tag, no `&` can start a character reference,
      no `![`, `](`, or `]:` can form an image, link, or link definition,
      no URL outside the allowlist and no `www.` host can autolink, no
      `other/repo#12` can cross-reference, and no `@` can mention (except
      inside a pinned `uses:` reference; see _neutralize_mentions).

    Code survives as text: commands and YAML read the same, though a few of
    the sequences above gain an invisible character inside them. Bare
    cross-references like #123 are left as they are. The function is
    idempotent: sanitizing twice changes nothing more.
    """
    text = _LINE_SEPARATORS.sub("\n", text)
    text = _CONTROL.sub("", text)
    for _ in range(STRIP_ROUNDS):
        before = text
        text = _unlink(_strip_tags(_strip_comments(_replace_dashes(text))), owner)
        if text == before:
            break
    text = _TAG_OPENER.sub("<" + ZWSP, text)
    text = _ENTITY.sub("&" + ZWSP, text)
    text = text.replace("![", "!" + ZWSP + "[").replace("](", "]" + ZWSP + "(")
    text = text.replace("]:", "]" + ZWSP + ":")
    text = _RENDERED_FENCE.sub(lambda m: m.group(1) + m.group(2) + ZWSP, text)
    text = _break_cross_references(text, owner)
    text = _neutralize_mentions(text)
    # Last, so that a URL any step above has put a break into is not kept
    # as a link to whatever is left of it.
    return _defang_urls(text, owner)


def sanitize_title(title: str, owner: str | None = None) -> str:
    """One line, sanitized, starting with "Prompt: "."""
    line = " ".join(sanitize(title, owner).split())
    stem = line
    while stem.lower().startswith("prompt:"):
        stem = stem[len("prompt:") :].strip()
    return (PROMPT_PREFIX + stem)[:TITLE_LIMIT].rstrip()


def sanitize_body(body: str, marker: str, owner: str | None = None) -> str:
    """The body as it will be filed: sanitized, with exactly one marker, last."""
    if len(body) > BODY_LIMIT:
        body = body[:BODY_LIMIT] + "\n\n[cut here: the draft was longer than muster files]"
    text = sanitize(body, owner).strip()  # removes every comment, a forged marker included
    return f"{text}\n\n{marker}\n"


def _open_issues(gh: GH, repo: str) -> list[dict[str, Any]]:
    """Open issues only: the endpoint also returns pull requests."""
    rows = gh.repo_paged(repo, "issues", {"state": "open"}, limit=1000)
    return [row for row in rows if isinstance(row, dict) and "pull_request" not in row]


def private_names_in(text: str, private: Iterable[str]) -> list[str]:
    """Private repo names that appear in `text` as whole words, any case."""
    plain = _CONTROL.sub("", text)
    return sorted(
        name
        for name in private
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", plain, re.IGNORECASE)
    )


def plan_issues(
    proposals: Iterable[ProposedIssue],
    gh: GH,
    repos: Iterable[Repo] | None = None,
    *,
    allow_private_mentions: bool = False,
) -> list[PlannedIssue]:
    """What filing these drafts would create. Reads only.

    `repos` is the fleet as last recorded (facts.json). It says which
    targets are public and which names are private. An issue for a repo
    that is not known to be private is blocked when its title or body names
    a private repo of the fleet as a whole word, and every issue is blocked
    when the fleet is not known at all. This is the last check before a
    draft becomes public. `allow_private_mentions` lifts the block; the
    visibility is still recorded. A repo with issues turned off blocks its
    own drafts and no others. A draft whose work is already on the default
    branch, or in an open pull request, is marked done and not created.

    Otherwise raises GHError for an unsafe repo name, or when open issues
    cannot be listed: without that list there is no way to know whether the
    issue already exists, and a duplicate under someone's name is worse
    than no issue.
    """
    known = {repo.name: repo for repo in repos} if repos is not None else None
    private = {name for name, repo in (known or {}).items() if repo.private}
    owner = gh.owner
    planned: list[PlannedIssue] = []
    to_check: dict[str, list[tuple[PlannedIssue, ProposedIssue]]] = {}
    cache: dict[str, list[dict[str, Any]]] = {}
    seen: set[tuple[str, str]] = set()
    closed: set[str] = set()  # repos with issues turned off
    for proposal in proposals:
        repo = check_segment(proposal.repo, "repo")
        marker = marker_for(proposal.key)
        title = sanitize_title(proposal.title, owner)
        if title == PROMPT_PREFIX.strip() or (repo, marker) in seen:
            continue  # nothing to say, or the same work twice
        seen.add((repo, marker))
        if repo not in cache:
            try:
                cache[repo] = _open_issues(gh, repo)
            except GHError as exc:
                if exc.status != 410:
                    raise
                cache[repo] = []
                closed.add(repo)
        existing_url = None
        for issue in cache[repo]:
            same_marker = marker in str(issue.get("body") or "")
            same_title = str(issue.get("title") or "").strip().casefold() == title.casefold()
            if same_marker or same_title:
                existing_url = str(issue.get("html_url") or issue.get("url") or "") or None
                if existing_url:
                    break
        body = sanitize_body(proposal.body, marker, owner)
        if known is None or repo not in known:
            visibility = "unknown"
        else:
            visibility = "private" if known[repo].private else "public"
        blocked = None
        if repo in closed:
            blocked = ISSUES_OFF
        elif not allow_private_mentions and visibility != "private":
            named = private_names_in(f"{title}\n{body}", private)
            if known is None:
                blocked = "the fleet is not known (no facts.json), so nothing says which repos are private"
            elif visibility == "unknown":
                blocked = "the target is not a repo of the recorded fleet, so it is treated as public"
            if named:
                blocked = (
                    f"the target is {'public' if visibility == 'public' else 'not known to be private'}"
                    f" and the text names the private repo{'' if len(named) == 1 else 's'}"
                    f" {', '.join(named)}"
                )
        planned.append(
            PlannedIssue(
                repo=repo,
                title=title,
                body=body,
                marker=marker,
                existing_url=existing_url,
                visibility=visibility,
                blocked=blocked,
            )
        )
        if proposal.fix is not None and planned[-1].to_create:
            to_check.setdefault(repo, []).append((planned[-1], proposal))

    def check(rows: list[tuple[PlannedIssue, ProposedIssue]]) -> None:
        work = OpenWork(gh)
        for issue, proposal in rows:
            status = work.status(issue.repo, proposal.branch, proposal.fix)
            issue.done, issue.overlaps = status.done, tuple(status.overlaps)

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        list(pool.map(check, to_check.values()))  # one repo at a time each; raises
    return planned


def plan_digest(planned: Iterable[PlannedIssue], owner: str) -> str:
    """A short digest of exactly what `--yes` would create, in order.

    sha256 over the owner and the repo, title, and body of every issue that
    would be created (not the ones skipped as existing or blocked). The dry
    run prints it and `muster file --yes --plan <digest>` requires it, so
    what is filed is what was read: a brief replaced in between changes the
    digest.
    """
    rows = [[issue.repo, issue.title, issue.body] for issue in planned if issue.to_create]
    payload = json.dumps([owner, rows], ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()[:DIGEST_CHARS]


def _created_url(stdout: str) -> str | None:
    for line in reversed(stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("https://"):
            return line
    return None


def _say(text: str, *, error: bool = False) -> None:
    """Print one line that came (in part) from a brief or from GitHub."""
    print(log_line(text), file=sys.stderr if error else sys.stdout)


def _show_body(body: str) -> None:
    """The body, line for line, in a form a CI log cannot act on.

    Every line is prefixed, so none can start with a workflow command, and
    invisible characters are dropped from the display and counted instead.
    """
    for line in body.splitlines():
        print("  | " + log_line(line, keep_spacing=True))
    hidden = body.count(ZWSP)
    if hidden:
        print(
            f"  ({hidden} zero-width space{'' if hidden == 1 else 's'} in the text above keep"
            " mentions, links, and markup inert; not shown)"
        )


def file_issues(
    planned: list[PlannedIssue],
    owner: str,
    *,
    yes: bool,
    runner: Callable[..., Any] = subprocess.run,
) -> list[str]:
    """Print the plan; with yes=True, create the issues that do not exist.

    Returns the URLs of the issues created (always empty for a dry run).
    Blocked issues are announced and never created. Creation stops at the
    first failure, which is reported on stderr along with how many were
    left untried. Raises GHError before doing anything if an owner, repo,
    or title is not one muster would have produced.
    """
    check_segment(owner, "owner")
    for issue in planned:
        check_segment(issue.repo, "repo")
        if not issue.title.startswith(PROMPT_PREFIX) or "\n" in issue.title:
            raise GHError("refusing to file an issue whose title is not a prompt")
        if not issue.body.rstrip().endswith(issue.marker):
            raise GHError("refusing to file an issue whose body does not end with its marker")

    urls: list[str] = []
    todo = [issue for issue in planned if issue.to_create]
    for number, issue in enumerate(planned, start=1):
        target = f"{owner}/{issue.repo}"
        _say(f"--- {number} of {len(planned)}: {target} ({issue.visibility})")
        _say(f"title: {issue.title}")
        if issue.existing_url:
            _say(f"skip: already open at {issue.existing_url}")
            print()
            continue
        if issue.done:
            _say(f"skip: {issue.done}")
            print()
            continue
        for url in issue.overlaps:
            _say(f"note: an open pull request changes the same files, but not all of this: {url}")
        if issue.blocked:
            for error in (False, True):
                _say(
                    f"BLOCKED, NOT FILED: {target}: {issue.blocked}."
                    + (
                        ""
                        if issue.blocked == ISSUES_OFF
                        else " Read the draft below; if it is fine to publish, pass"
                        " --allow-private-mentions."
                    ),
                    error=error,
                )
            _show_body(issue.body)
            print()
            continue
        if not yes:
            _say(f"would create this issue in {target} (dry run):")
            _show_body(issue.body)
            continue

        _say("creating:")
        _show_body(issue.body)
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
            _say(
                f"muster: creating the issue in {target} failed: {failure}."
                f" Stopped; {len(urls)} created, {left} not attempted.",
                error=True,
            )
            break
        urls.append(url)
        _say(f"created: {url}")
        print()
    return urls
