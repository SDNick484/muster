"""Read-only GitHub access through the `gh` CLI.

This is the only module the collectors and the triage agent use to reach
GitHub, and it can only issue GET requests scoped to one owner. Writing
(filing issues) lives in muster.issues and nowhere else.
"""

from __future__ import annotations

import json
import re
import subprocess
from typing import Any, Protocol
from urllib.parse import parse_qsl, urlsplit

_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")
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
    """The query string of the rel="next" link, if the headers carry one."""
    for line in head.splitlines():
        name, _, value = line.partition(":")
        if name.strip().lower() != "link":
            continue
        match = _NEXT_LINK.search(value)
        if match:
            return urlsplit(match.group(1)).query or None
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


def check_segment(value: str, what: str) -> str:
    """Refuse anything that is not a plain owner or repo name."""
    if not _SAFE_SEGMENT.match(value) or value in (".", ".."):
        raise GHError(f"refusing unsafe {what}: {value!r}")
    return value


def check_repo_path(path: str) -> str:
    """A path inside a repo: no traversal, no query, no leading slash."""
    if (
        not path
        or path.startswith("/")
        or "?" in path
        or "#" in path
        or any(part in ("..", "") for part in path.split("/"))
        or any(ord(c) < 32 for c in path)
    ):
        raise GHError(f"refusing unsafe repo path: {path!r}")
    return path


class GhCli:
    """GET-only wrapper over `gh api`.

    - Every request is `gh api --method GET`; there is no way to pass a verb.
    - 404 from file()/ls() means "not there" and returns None / [].
      Everything else raises GHError with .status set when gh reported one.
    - Paths are REST paths without a leading slash, e.g. "repos/o/r/pulls".
    """

    def __init__(self, owner: str, timeout: float = 60.0) -> None:
        self.owner = check_segment(owner, "owner")
        self.timeout = timeout

    # -- low level ---------------------------------------------------------

    def _run(self, args: list[str]) -> str:
        cmd = ["gh", "api", "--method", "GET", *args]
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

    @staticmethod
    def _check_api_path(path: str) -> str:
        if path.startswith(("/", "http")) or ".." in path.split("/"):
            raise GHError(f"refusing unsafe API path: {path!r}")
        return path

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
        while len(items) < limit:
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
        """Raw text of one file on the default branch (or `ref`); None if absent."""
        args = [self._repo(repo, f"contents/{check_repo_path(path)}")]
        args += ["-H", "Accept: application/vnd.github.raw+json"]
        if ref:
            args += ["-f", f"ref={ref}"]
        try:
            return self._run(args)
        except GHError as exc:
            if exc.status == 404:
                return None
            raise

    def ls(self, repo: str, path: str = "", ref: str | None = None) -> list[str]:
        """Names directly under a directory; [] if it does not exist.
        Directories are returned with a trailing slash."""
        suffix = f"contents/{check_repo_path(path)}" if path else "contents"
        try:
            data = self.get(self._repo(repo, suffix), {"ref": ref} if ref else None)
        except GHError as exc:
            if exc.status == 404:
                return []
            raise
        if not isinstance(data, list):
            return []
        return [e["name"] + ("/" if e.get("type") == "dir" else "") for e in data]
