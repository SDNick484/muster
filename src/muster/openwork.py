"""Whether a drafted prompt's work is already done, or already under way.

The findings are from the last full run, so by the time someone files them
the fix may be on the default branch, or in an open pull request. Titles do
not decide that: the files do. A Fix knows which files a prompt is about and
can read them at any commit and say whether the problem is gone there.

Only pull requests from a branch of the same repo into its default branch
count. Anyone can open one from a fork, and that must not keep an issue from
being filed.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import yaml

from muster.models import Finding

if TYPE_CHECKING:
    from muster.gh import GH

MAX_PULLS = 50  # open pull requests looked at per repo
MAX_FILES = 300  # changed files listed per pull request
MAX_CHARS = 16_000_000

_SHA = re.compile(r"[0-9a-f]{40}\Z")
_DECISIVE = ("success", "failure", "timed_out", "startup_failure")

Read = Callable[[str], "str | None"]


@dataclass(frozen=True)
class Fix:
    files: tuple[str, ...]  # what the work changes
    # Given a reader for one commit: is the problem gone there? None when the
    # files cannot tell, as for a red build.
    gone: Callable[[Read], bool] | None = None
    workflow_id: int | None = None  # for a red build: the workflow to look at


@dataclass
class Status:
    done: str | None = None  # why there is nothing left to file
    overlaps: list[str] = field(default_factory=list)  # pull requests on the same files


# -- is it gone in these files? ----------------------------------------------


def _covers(version: str, fixed: list[str]) -> bool:
    """The rule of lowest_version_with_every_fix, for one version."""
    from muster.collectors.vulns import version_tuple

    have = version_tuple(version)
    fixes = [version_tuple(f) for f in fixed]
    if have is None or not fixes or None in fixes:
        return False
    return any(f[0] == have[0] and f <= have for f in fixes) or have >= max(fixes)


def upgrades(findings: list[Finding]) -> Fix:
    """Gone when no lock file pins a version that an advisory with a fix affects."""
    needs: list[tuple[str, str, list[str]]] = []  # path, package, fixed versions
    for finding in findings:
        evidence = finding.evidence
        fixed = [v for v in evidence.get("fixed") or [] if isinstance(v, str)]
        if fixed:
            needs += [
                (path, str(evidence.get("package")), fixed)
                for path in evidence.get("lockfiles") or []
                if isinstance(path, str)
            ]
    paths = tuple(sorted({path for path, _, _ in needs}))

    def gone(read: Read) -> bool:
        from muster.collectors.vulns import pins_in

        pins = {}
        for path in paths:
            text = read(path)
            try:
                pins[path] = None if text is None else pins_in(path, text)
            except (ValueError, RecursionError):
                pins[path] = None
            if not pins[path]:
                return False  # gone, empty, or unreadable: no proof of a fix
        return bool(needs) and all(
            _covers(pin.version, fixed)
            for path, package, fixed in needs
            for pin in pins[path]
            if pin.name == package
        )

    return Fix(paths, gone)


def _workflows(read: Read, paths: tuple[str, ...]) -> list[dict[Any, Any]] | None:
    docs = []
    for path in paths:
        try:
            doc = yaml.safe_load(read(path) or "")
        except (yaml.YAMLError, RecursionError, ValueError):
            return None
        if not isinstance(doc, dict):
            return None
        docs.append(doc)
    return docs


def pins(actions: set[str], paths: tuple[str, ...]) -> Fix:
    """Gone when none of these actions is used by anything but a commit SHA."""

    def gone(read: Read) -> bool:
        from muster.collectors.actions import uses_in

        docs = _workflows(read, paths)
        if not docs:
            return False
        used = [uses.partition("@") for doc in docs for uses in uses_in(doc)]
        return all(_SHA.match(ref) for action, _, ref in used if action in actions)

    return Fix(paths, gone)


def permissions(paths: tuple[str, ...]) -> Fix:
    def gone(read: Read) -> bool:
        from muster.collectors.actions import lacks_permissions

        docs = _workflows(read, paths)
        return bool(docs) and not any(lacks_permissions(doc) for doc in docs or [])

    return Fix(paths, gone)


def dependabot(path: str | None, missing: list[str], uv_lock: bool) -> Fix:
    paths = (path,) if path else (".github/dependabot.yml", ".github/dependabot.yaml")

    def gone(read: Read) -> bool:
        from muster.collectors.deps import configured_ecosystems, missing_ecosystems

        for candidate in paths:
            text = read(candidate)
            if text is None:
                continue
            try:
                configured = configured_ecosystems(text)
            except ValueError:
                return False
            return not missing_ecosystems(set(missing), configured, uv_lock)
        return False

    return Fix(paths, gone)


# -- looking ------------------------------------------------------------------


class OpenWork:
    """Looks a drafted fix up on GitHub. Reads only, and each thing once.

    A GHError is not caught: not knowing whether the work is under way is a
    reason to stop, as it is for the list of open issues.
    """

    def __init__(self, gh: GH) -> None:
        self.gh = gh
        self._pulls: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._changed: dict[tuple[str, int], set[str]] = {}
        self._texts: dict[tuple[str, str, str], str | None] = {}

    def status(self, repo: str, branch: str, fix: Fix) -> Status:
        if fix.workflow_id is not None and self._green(repo, branch, fix.workflow_id):
            return Status(done=f"the workflow has passed on {branch} since that run")
        if fix.gone is not None and fix.gone(self._reader(repo, branch)):
            return Status(done=f"already fixed on {branch} since that run")
        status = Status()
        for pull in self._open_pulls(repo, branch):
            if not self._files(repo, pull["number"]) & set(fix.files):
                continue
            if fix.gone is not None and fix.gone(self._reader(repo, pull["sha"])):
                return Status(done=f"an open pull request already does this: {pull['url']}")
            status.overlaps.append(pull["url"])
        return status

    def _green(self, repo: str, branch: str, workflow_id: int) -> bool:
        rows = self.gh.repo_paged(
            repo,
            f"actions/workflows/{workflow_id}/runs",
            {"branch": branch, "status": "completed"},
            limit=30,
        )
        for run in rows:
            # A fork's branch can have the same name as ours.
            if run.get("event") in ("pull_request", "pull_request_target"):
                continue
            if run.get("conclusion") in _DECISIVE:
                return run["conclusion"] == "success"
        return False

    def _reader(self, repo: str, ref: str) -> Read:
        def read(path: str) -> str | None:
            key = (repo, ref, path)
            if key not in self._texts:
                text = self.gh.file(repo, path, ref)
                self._texts[key] = text if text is None or len(text) <= MAX_CHARS else None
            return self._texts[key]

        return read

    def _open_pulls(self, repo: str, branch: str) -> list[dict[str, Any]]:
        key = (repo, branch)
        if key not in self._pulls:
            rows = self.gh.repo_paged(
                repo, "pulls", {"state": "open", "base": branch}, limit=MAX_PULLS
            )
            self._pulls[key] = [
                {"number": row["number"], "sha": row["head"]["sha"], "url": str(row.get("html_url"))}
                for row in rows
                if self._ours(row, repo)
            ]
        return self._pulls[key]

    def _ours(self, row: dict[str, Any], repo: str) -> bool:
        head = row.get("head") or {}
        name = str((head.get("repo") or {}).get("full_name") or "")
        return (
            name.lower() == f"{self.gh.owner}/{repo}".lower()
            and isinstance(row.get("number"), int)
            and bool(_SHA.match(str(head.get("sha") or "")))
        )

    def _files(self, repo: str, number: int) -> set[str]:
        key = (repo, number)
        if key not in self._changed:
            rows = self.gh.repo_paged(repo, f"pulls/{number}/files", limit=MAX_FILES)
            self._changed[key] = {str(row.get("filename")) for row in rows}
        return self._changed[key]
