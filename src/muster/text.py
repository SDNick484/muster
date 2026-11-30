"""Small text helpers shared by the stages that print or publish untrusted text.

Everything muster reads from GitHub, and everything the triage agent writes
after reading it, may have been chosen by someone else. These helpers are
the single definition of:

  - which hosts may be linked (the brief and filed issues use the same list);
  - how an `@` is kept from becoming a mention;
  - how a line of such text is printed to a terminal or a CI job log.
"""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

ZWSP = "\u200b"

# Hosts a brief may link to. Anything else is shown as text. Filed issues
# are stricter: see issue_link_allowed.
LINK_HOSTS = frozenset({"github.com", "osv.dev", "docs.github.com"})

# C0 and C1 controls, zero-width characters, bidirectional overrides, and
# the Unicode line and paragraph separators.
_UNPRINTABLE = re.compile(
    "[\u0000-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]"
)
_SPACES = re.compile(r"\s+")
_SAFE_URL_CHARS = re.compile(r"[A-Za-z0-9._~/#?=&%+:,;@!$'()*-]*\Z")


def neutralize_at(text: str) -> str:
    """Follow every `@` with a zero-width space, so GitHub sees no mention.

    GitHub looks for mentions after Markdown is parsed, where a backslash no
    longer helps; a character between the `@` and the name does.
    """
    return text.replace("@", "@" + ZWSP)


def one_line(text: object, limit: int | None = None) -> str:
    """Untrusted text as one line: no control or invisible characters, no
    line breaks, runs of whitespace collapsed."""
    out = _SPACES.sub(" ", _UNPRINTABLE.sub(" ", "" if text is None else str(text))).strip()
    if limit is not None and len(out) > limit:
        out = out[: max(0, limit - 3)].rstrip() + "..."
    return out


def log_line(text: object, limit: int | None = None, *, keep_spacing: bool = False) -> str:
    """One line that is safe to print where a CI runner reads the output.

    GitHub Actions treats a line starting with `::` as a workflow command
    (`::error`, `::add-mask::`, `::set-output`) and still honours the older
    `##[command]` form anywhere in a line. Both are broken up here, so text
    from a repository or from the agent cannot issue one. `keep_spacing`
    keeps indentation and runs of spaces (for showing a drafted body).
    """
    if keep_spacing:
        raw = ("" if text is None else str(text)).replace("\t", "    ")
        out = _UNPRINTABLE.sub("", re.sub(r"[\r\n\u2028\u2029\u0085]", " ", raw))
        if limit is not None:
            out = out[:limit]
    else:
        out = one_line(text, limit)
    out = out.replace("##[", "## [")
    if out.lstrip().startswith("::"):
        cut = len(out) - len(out.lstrip())
        out = out[:cut] + ": :" + out[cut + 2 :]
    return out


def _plain_path(path: str) -> bool:
    """No dot segments, encoded separators, or backslashes in a URL path."""
    lowered = path.lower()
    if "\\" in path or "%2e" in lowered or "%2f" in lowered or "%5c" in lowered:
        return False
    return not any(part in (".", "..") for part in unquote(path).split("/"))


def link_host_allowed(url: str) -> bool:
    """Whether a brief may link to this URL: plain https to a listed host."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    return (
        parts.scheme == "https"
        and "@" not in parts.netloc
        and port is None
        and (parts.hostname or "") in LINK_HOSTS
    )


def issue_link_allowed(url: str, owner: str | None) -> bool:
    """Whether a filed issue may keep this URL as a live link.

    Stricter than the brief: on github.com only the fleet owner's own pages
    and the advisory database, because a link to anyone else's issue or pull
    request leaves a cross-reference on it under the filer's name.
    """
    if not _SAFE_URL_CHARS.match(url) or "@" in url or not link_host_allowed(url):
        return False
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.netloc != host or not _plain_path(parts.path):
        return False
    if host != "github.com":
        return True
    segments = [segment for segment in parts.path.split("/") if segment]
    if not segments:
        return False
    if segments[0] == "advisories":
        return True
    return bool(owner) and segments[0].lower() == str(owner).lower() and len(segments) >= 2
