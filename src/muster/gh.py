"""Read-only GitHub access through the `gh` CLI.

This is the only module the collectors and the triage agent use to reach
GitHub, and it can only issue GET requests scoped to one owner. The scope is
enforced on the request path itself (see check_api_path), and every piece of
a path that came from a repository is percent-encoded first. Writing
(filing issues) lives in muster.issues and nowhere else.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from typing import Any, Protocol
from urllib.parse import parse_qsl, quote, unquote, urlsplit

_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+\Z")
# What quote() can produce: unreserved characters, slashes, and %XX escapes.
_API_PATH = re.compile(r"(?:[A-Za-z0-9._~/-]|%[0-9A-Fa-f]{2})+\Z")
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")
MAX_PATH_CHARS = 1024
MAX_PAGES = 50
API_HOST = "api.github.com"
_HTTP_STATUS = re.compile(r"\(HTTP (\d{3})\)")
_RATE_LIMIT_TAIL = re.compile(
    r"(?<=rate limit exceeded)( for user ID \d+)?\. If you reach out.*", re.DOTALL
)
_NEXT_LINK = re.compile(r'<([^<>]+)>\s*;[^,]*\brel="next"')


class GHError(Exception):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def _flatten(page: Any) -> list[Any]:
    """One page of a list endpoint as a list, unwrapping the usual envelope."""
    if isinstance(page, list):
        return page
    if isinstance(page, dict):
        lists = [v for v in page.values() if isinstance(v, list)]
        return lists[0] if len(lists) == 1 else [page]
    return []


def _split_response(out: str) -> tuple[str, str]:
    """`gh api --include` output as (status line and headers, body)."""
    for blank in ("\r\n\r\n", "\n\n"):
        head, found, body = out.partition(blank)
        if found:
            return head, body
    return out, ""


def _next_page_params(head: str) -> str | None:
    """The query string of the rel="next" link, if the headers carry one.

    Only the query is ever used, on the path the caller already had checked.
    A next link that is not https on the API host means the response is not
    what it should be, and the listing cannot be trusted to be complete.
    """
    for line in head.splitlines():
        name, _, value = line.partition(":")
        if name.strip().lower() != "link":
            continue
        match = _NEXT_LINK.search(value)
        if match:
            try:
                parts = urlsplit(match.group(1))
                host = parts.hostname
            except ValueError:
                parts, host = None, None
            if parts is None or parts.scheme != "https" or host != API_HOST:
                raise GHError("refusing a next-page link that does not point at the GitHub API")
            return parts.query or None
    return None


def _tidy_error(line: str, status: int | None) -> str:
    """GitHub's rate-limit message without its per-request tail.

    The full text carries a user id, a request id, and a timestamp, which
    make two hundred identical failures look like two hundred different ones.
    """
    match = _RATE_LIMIT_TAIL.search(line)
    if not match:
        return line
    suffix = f" (HTTP {status})" if status else ""
    return line[: match.start()].rstrip(". ") + suffix


def is_rate_limit(exc: GHError) -> bool:
    """Whether a failure is GitHub throttling rather than a real refusal.

    Primary and secondary rate limits arrive as 403 or 429, so the status
    alone cannot tell "slow down" from "this token may not read that".
    """
    return exc.status == 429 or (exc.status == 403 and "rate limit" in str(exc).lower())


class GH(Protocol):
    """What collectors may ask of GitHub. See GhCli for semantics."""

    owner: str

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any: ...

    def get_paged(
        self, path: str, params: dict[str, Any] | None = None, limit: int = 300
    ) -> list[Any]: ...

    def get_text(self, path: str, accept: str = "application/vnd.github.raw+json") -> str: ...

    def repo_get(self, repo: str, suffix: str = "", params: dict[str, Any] | None = None) -> Any: ...

    def repo_paged(
        self, repo: str, suffix: str, params: dict[str, Any] | None = None, limit: int = 300
    ) -> list[Any]: ...

    def file(self, repo: str, path: str, ref: str | None = None) -> str | None: ...

    def ls(self, repo: str, path: str = "", ref: str | None = None) -> list[str]: ...


def _refused(what: str, value: object) -> GHError:
    """A refusal that never quotes what it refused.

    The value may be text chosen by whoever controls a repository (a file
    name, a branch name), and these messages are shown to the triage agent
    and printed in CI logs. So: a fixed phrase and a length, nothing else.
    """
    size = len(value) if isinstance(value, str) else 0
    return GHError(f"refusing unsafe {what} ({size} characters)")


def _decoded_forms(value: str) -> list[str] | None:
    """`value` and every form it percent-decodes to; None if that never
    settles. A server may decode once or more than once, so a traversal is
    looked for at every depth."""
    forms = [value]
    for _ in range(4):
        decoded = unquote(forms[-1])
        if decoded == forms[-1]:
            return forms
        forms.append(decoded)
    return None


def _traverses(value: str) -> bool:
    """Whether any decoding of `value` has a `.` or `..` segment, an empty
    segment, or a backslash."""
    forms = _decoded_forms(value)
    if forms is None:
        return True
    for form in forms:
        if "\\" in form or any(part in ("", ".", "..") for part in form.split("/")):
            return True
    return False


def check_segment(value: str, what: str) -> str:
    """Refuse anything that is not a plain owner or repo name."""
    if not isinstance(value, str) or not _SAFE_SEGMENT.match(value) or value in (".", ".."):
        raise _refused(what, value)
    return value


def check_repo_path(path: str) -> str:
    """A path inside a repo, as plain text (not percent-encoded).

    Refused: empty, a leading slash, an empty segment, a control character,
    a backslash, and any segment that is `.` or `..` or that percent-decodes
    (at any depth) to one of those or to something containing a slash or a
    backslash. Everything else, including `?`, `#`, `%`, and spaces, is a
    legitimate file name: GhCli percent-encodes each segment before it
    reaches the API, so none of it is read as URL syntax.
    """
    if (
        not isinstance(path, str)
        or not path
        or len(path) > MAX_PATH_CHARS
        or path.startswith("/")
        or any(ord(c) < 32 or ord(c) == 127 for c in path)
    ):
        raise _refused("repo path", path)
    for part in path.split("/"):
        forms = _decoded_forms(part)
        if forms is None or any(
            form in ("", ".", "..") or "/" in form or "\\" in form for form in forms
        ):
            raise _refused("repo path", path)
    return path


def check_ref(ref: str) -> str:
    """A branch, tag, or commit name fit to send as the `ref` parameter.

    It travels as a query value, which gh encodes, so it cannot change the
    request path. This refuses what git itself refuses in a ref name, so an
    odd default branch name fails here with a fixed message instead of being
    echoed back in an API error.
    """
    if (
        not isinstance(ref, str)
        or not ref
        or len(ref) > 255
        or ref.startswith(("-", "/"))
        or ".." in ref
        or "//" in ref
        or any(ord(c) <= 32 or ord(c) == 127 or c in "\\?*[~^:" for c in ref)
    ):
        raise _refused("ref", ref)
    return ref


def encode_repo_path(path: str) -> str:
    """A checked repo path with every segment percent-encoded (`%` -> `%25`)."""
    return quote(check_repo_path(path), safe="/")


def check_api_path(path: str, owner: str) -> str:
    """Refuse any REST path muster has no business requesting.

    The path is one argv entry of `gh api`. gh treats anything containing
    `://` as a full URL to any host, expands `{owner}`-style placeholders,
    reads a leading `-` as a flag, and GitHub resolves dot segments on its
    side, encoded or not. So the path must:

      - be `user/repos`, `users/<owner>/repos`, or start with
        `repos/<owner>/<repo>` for this wrapper's one owner (the only
        shapes any caller uses);
      - consist of URL-safe characters and well-formed `%XX` escapes only;
      - contain no `%2e`, and no `.`/`..`/empty segment or backslash at any
        depth of percent-decoding.
    """
    bad = (
        not isinstance(path, str)
        or not path
        or len(path) > MAX_PATH_CHARS
        or not _API_PATH.match(path)
        or "%2e" in path.lower()
        or _traverses(path)
    )
    if not bad:
        parts = path.split("/")
        if path == "user/repos" or parts == ["users", owner, "repos"]:
            return path
        bad = not (
            len(parts) >= 3
            and parts[0] == "repos"
            and parts[1] == owner
            and _SAFE_SEGMENT.match(parts[2])
        )
    if bad:
        raise _refused("API path", path)
    return path


def _probe_rate_limit() -> tuple[int, float]:
    """(requests left this hour, epoch second the hour resets). Asking is free:
    GitHub does not count the rate_limit endpoint against the limit."""
    proc = subprocess.run(
        ["gh", "api", "--method", "GET", "rate_limit"],
        capture_output=True, text=True, timeout=30, check=True,
    )
    core = json.loads(proc.stdout)["resources"]["core"]
    return int(core["remaining"]), float(core["reset"])


def _say(message: str) -> None:
    print(f"muster: {message}", file=sys.stderr, flush=True)


class Pacer:
    """Keeps muster from crowding out everything else that uses the token.

    Two independent brakes, both shared by every thread using one GhCli:

    - calls_per_hour spaces requests evenly, so a full run trickles along
      for a few hours instead of spending its calls in one burst. 0 = no
      spacing.
    - reserve is the number of requests muster always leaves in the hourly
      allowance for other work. Every PROBE_EVERY requests it asks GitHub
      what is left; below the reserve, all requests wait for the reset.
      0 = never check.

    If the allowance cannot be read, requests carry on: a failed probe must
    not stall a run, and the limit itself is still reported as "could not
    check" by the collectors when it is hit.
    """

    PROBE_EVERY = 25
    MAX_PAUSE = 3700.0  # the window is an hour; never sleep much past one

    def __init__(
        self,
        calls_per_hour: float = 0,
        reserve: int = 0,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        probe: Callable[[], tuple[int, float]] = _probe_rate_limit,
        notify: Callable[[str], None] = _say,
    ) -> None:
        self.interval = 3600.0 / calls_per_hour if calls_per_hour > 0 else 0.0
        self.reserve = max(0, int(reserve))
        self._clock, self._wall, self._sleep = clock, wall, sleep
        self._probe, self._notify = probe, notify
        self._lock = threading.Lock()
        self._probe_lock = threading.Lock()
        self._next = 0.0  # earliest clock time the next request may start
        self.calls = 0
        self.paused_seconds = 0.0

    def wait(self) -> None:
        """Block until this request may go. Called once before every request."""
        with self._lock:
            self.calls += 1
            probe_due = self.reserve > 0 and self.calls % self.PROBE_EVERY == 1
        if probe_due:
            self._hold_for_reserve()
        with self._lock:
            now = self._clock()
            slot = max(now, self._next)
            self._next = slot + self.interval
            delay = slot - now
        if delay > 0:
            self._sleep(delay)

    def _hold_for_reserve(self) -> None:
        with self._probe_lock:
            for _ in range(3):
                try:
                    remaining, reset = self._probe()
                except Exception:  # noqa: BLE001 - unknown allowance: carry on
                    return
                if remaining >= self.reserve:
                    return
                pause = min(max(reset - self._wall(), 0.0) + 5.0, self.MAX_PAUSE)
                self._notify(
                    f"GitHub allowance is at {remaining}, under the reserve of {self.reserve};"
                    f" pausing {pause / 60:.0f} min until it resets"
                )
                with self._lock:
                    # Every other thread queues behind the pause too.
                    self._next = max(self._next, self._clock() + pause)
                self.paused_seconds += pause
                self._sleep(pause)


class GhCli:
    """GET-only wrapper over `gh api`.

    - Every request is `gh api --method GET`; there is no way to pass a verb.
    - 404 from file()/ls() means "not there" and returns None / [].
      Everything else raises GHError with .status set when gh reported one.
    - Paths are REST paths without a leading slash, e.g. "repos/o/r/pulls",
      and every one passes check_api_path: this owner's repos, or the two
      repo listings, and nothing that could resolve to anything else.
    """

    def __init__(self, owner: str, timeout: float = 60.0, pacer: Pacer | None = None) -> None:
        self.owner = check_segment(owner, "owner")
        self.timeout = timeout
        self.pacer = pacer

    # -- low level ---------------------------------------------------------

    def _run(self, args: list[str]) -> str:
        cmd = ["gh", "api", "--method", "GET", *args]
        if self.pacer is not None:
            self.pacer.wait()
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise GHError(f"gh timed out after {self.timeout}s") from exc
        except FileNotFoundError as exc:
            raise GHError("gh CLI not found on PATH") from exc
        if proc.returncode != 0:
            match = _HTTP_STATUS.search(proc.stderr)
            status = int(match.group(1)) if match else None
            first = proc.stderr.strip().splitlines()[0] if proc.stderr.strip() else "gh failed"
            # GitHub's message can quote what was asked for (a branch name,
            # say), so it is untrusted text: one line, no control characters.
            first = _CONTROL.sub(" ", first)
            raise GHError(_tidy_error(first, status)[:300], status)
        return proc.stdout

    @staticmethod
    def _param_args(params: dict[str, Any] | None) -> list[str]:
        args: list[str] = []
        for key, value in (params or {}).items():
            if value is None:
                continue
            if isinstance(value, bool):
                value = "true" if value else "false"
            # -f sends a raw string; with --method GET gh puts it in the query.
            args += ["-f", f"{key}={value}"]
        return args

    def _check_api_path(self, path: str) -> str:
        return check_api_path(path, self.owner)

    # -- GH protocol -------------------------------------------------------

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        out = self._run([self._check_api_path(path), *self._param_args(params)])
        return json.loads(out) if out.strip() else None

    def get_paged(
        self, path: str, params: dict[str, Any] | None = None, limit: int = 300
    ) -> list[Any]:
        """Up to `limit` items, fetching no more pages than that takes.

        Flattens list pages and the common {"total_count": n, "<things>":
        [...]} envelope. A limit of 100 or less is one request of exactly
        that size. A larger one fetches a page at a time, following the
        `Link: rel="next"` header (which works for endpoints that page by
        number and for those that page by cursor), and stops at the limit or
        at the last page.
        """
        if limit <= 0:
            return []
        merged = dict(params or {})
        api_path = self._check_api_path(path)
        if limit <= 100:
            merged["per_page"] = limit
            out = self._run([api_path, *self._param_args(merged)])
            return _flatten(json.loads(out) if out.strip() else [])[:limit]
        merged.setdefault("per_page", 100)
        items: list[Any] = []
        seen: set[str] = set()
        for _ in range(MAX_PAGES):
            if len(items) >= limit:
                break
            out = self._run([api_path, "--include", *self._param_args(merged)])
            head, body = _split_response(out)
            items.extend(_flatten(json.loads(body) if body.strip() else []))
            following = _next_page_params(head)
            # Only the query of the next link is used, on the path already
            # checked above, and never the same query twice.
            if not following or following in seen:
                break
            seen.add(following)
            merged = dict(parse_qsl(following, keep_blank_values=True))
        return items[:limit]

    def get_text(self, path: str, accept: str = "application/vnd.github.raw+json") -> str:
        # Actions logs are full of ANSI colour, which gh refuses to print
        # without this flag. Callers treat the text as untrusted and strip it.
        return self._run(
            [self._check_api_path(path), "--allow-escape-sequences", "-H", f"Accept: {accept}"]
        )

    def _repo(self, repo: str, suffix: str = "") -> str:
        base = f"repos/{self.owner}/{check_segment(repo, 'repo')}"
        return f"{base}/{suffix}" if suffix else base

    def repo_get(self, repo: str, suffix: str = "", params: dict[str, Any] | None = None) -> Any:
        return self.get(self._repo(repo, suffix), params)

    def repo_paged(
        self, repo: str, suffix: str, params: dict[str, Any] | None = None, limit: int = 300
    ) -> list[Any]:
        return self.get_paged(self._repo(repo, suffix), params, limit)

    def file(self, repo: str, path: str, ref: str | None = None) -> str | None:
        """Raw text of one file on the default branch (or `ref`); None if absent.

        `path` is plain text. Each segment is percent-encoded here, so a `%`,
        `?`, or `#` in a file name is a character of the name and never URL
        syntax, and `%2e%2e` asks for a file called that instead of walking
        up to another owner's repository.
        """
        args = [self._check_api_path(self._repo(repo, f"contents/{encode_repo_path(path)}"))]
        args += ["-H", "Accept: application/vnd.github.raw+json"]
        if ref:
            args += ["-f", f"ref={check_ref(ref)}"]
        try:
            return self._run(args)
        except GHError as exc:
            if exc.status == 404:
                return None
            raise

    def ls(self, repo: str, path: str = "", ref: str | None = None) -> list[str]:
        """Names directly under a directory; [] if it does not exist.
        Directories are returned with a trailing slash."""
        suffix = f"contents/{encode_repo_path(path)}" if path else "contents"
        try:
            data = self.get(self._repo(repo, suffix), {"ref": check_ref(ref)} if ref else None)
        except GHError as exc:
            if exc.status == 404:
                return []
            raise
        if not isinstance(data, list):
            return []
        return [e["name"] + ("/" if e.get("type") == "dir" else "") for e in data]
