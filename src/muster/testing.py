"""Test doubles. Shipped in the package so every test file uses the same fake."""

from __future__ import annotations

from typing import Any

from muster.gh import GHError, check_ref, check_repo_path, check_segment


class FakeGH:
    """An in-memory GH.

    routes: {"repos/o/r/pulls": [...]} maps an exact API path to its JSON.
        A value that is a GHError instance is raised instead of returned.
        A callable value is called with params and its result returned.
    files: {("repo", "path/to/file"): "text"} backs file() and ls().
        ("repo", "path/to/file", "ref") overrides it for file() at that ref.

    Unknown API paths raise GHError(status=404), like GitHub does.
    Every call is appended to .calls as (method_name, path, params).
    """

    def __init__(
        self,
        owner: str = "octo",
        routes: dict[str, Any] | None = None,
        files: dict[tuple[str, ...], str] | None = None,
    ) -> None:
        self.owner = owner
        self.routes = dict(routes or {})
        self.files = dict(files or {})
        self.calls: list[tuple[str, str, dict[str, Any] | None]] = []

    def _lookup(self, path: str, params: dict[str, Any] | None) -> Any:
        if path not in self.routes:
            raise GHError(f"Not Found: {path}", 404)
        value = self.routes[path]
        if isinstance(value, GHError):
            raise value
        if callable(value):
            return value(params)
        return value

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        self.calls.append(("get", path, params))
        return self._lookup(path, params)

    def get_paged(
        self, path: str, params: dict[str, Any] | None = None, limit: int = 300
    ) -> list[Any]:
        self.calls.append(("get_paged", path, params))
        value = self._lookup(path, params)
        if isinstance(value, dict):
            lists = [v for v in value.values() if isinstance(v, list)]
            value = lists[0] if len(lists) == 1 else [value]
        return list(value)[:limit]

    def get_text(self, path: str, accept: str = "application/vnd.github.raw+json") -> str:
        self.calls.append(("get_text", path, None))
        return str(self._lookup(path, None))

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
        check_segment(repo, "repo")
        check_repo_path(path)
        if ref:
            check_ref(ref)
        self.calls.append(("file", f"{repo}:{path}", None))
        return self.files.get((repo, path, ref or ""), self.files.get((repo, path)))

    def ls(self, repo: str, path: str = "", ref: str | None = None) -> list[str]:
        check_segment(repo, "repo")
        if path:
            check_repo_path(path)
        if ref:
            check_ref(ref)
        self.calls.append(("ls", f"{repo}:{path}", None))
        prefix = f"{path.rstrip('/')}/" if path else ""
        names: set[str] = set()
        for file_repo, file_path, *_ in self.files:
            if file_repo != repo or not file_path.startswith(prefix):
                continue
            rest = file_path[len(prefix):]
            head, sep, _ = rest.partition("/")
            names.add(head + ("/" if sep else ""))
        return sorted(names)
