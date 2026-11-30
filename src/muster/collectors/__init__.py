"""Collectors: read-only fact gatherers, one module per concern.

Each module exposes

    NAME: str                      # equals its key in REGISTRY
    def collect(ctx: Context) -> list[Finding]

A collector loops over ctx.repos itself. It must:
  - only read (ctx.gh is GET-only; ctx.http is for public vulnerability
    databases and must never carry a repo name or the owner);
  - call ctx.error(NAME, repo, message) and carry on when one repo cannot be
    read, instead of raising and losing the other repos; pass check="<key
    prefix>" when only one of its checks for that repo failed, so the others
    can still resolve;
  - pass any string that came from a repo (a file name from a listing, a
    path found inside a file, a branch name) to ctx.gh inside a try of its
    own: the wrapper refuses names it will not request, and one refused or
    unreadable item must cost a scoped ctx.error, not the repo's other
    findings;
  - skip, with a ctx.error, any fetched file over a size cap before parsing
    it, and keep the patterns that read file contents linear;
  - emit Findings with stable keys (see muster.models.Finding).
"""

from __future__ import annotations

import importlib
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any

from muster.models import CollectorError, Finding, Repo

if TYPE_CHECKING:
    import httpx

    from muster.config import Config
    from muster.gh import GH

# name -> module path. Imported lazily so one broken collector cannot stop
# the others from loading.
REGISTRY: dict[str, str] = {
    "ci": "muster.collectors.ci",
    "backlog": "muster.collectors.backlog",
    "deps": "muster.collectors.deps",
    "vulns": "muster.collectors.vulns",
    "actions": "muster.collectors.actions",
    "settings": "muster.collectors.settings",
}


@dataclass
class Context:
    gh: GH
    config: Config
    repos: list[Repo]
    now: datetime  # timezone-aware UTC; collectors never call datetime.now()
    http: httpx.Client | None = None
    errors: list[CollectorError] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def owner(self) -> str:
        return self.gh.owner

    def error(
        self, collector: str, repo: str | None, message: str, check: str | None = None
    ) -> None:
        """Record that something could not be read.

        Without `check`, every finding of `collector` for `repo` (or for all
        repos when repo is None) is carried as unread instead of resolved.
        With `check`, only findings whose key equals it, or starts with it
        followed by "-", ":", or "/", are shielded; use it when one endpoint
        failed and the collector's other checks for the repo still ran.
        """
        with self._lock:
            self.errors.append(CollectorError(collector, repo, str(message)[:300], check))

    def threshold(self, name: str, default: Any) -> Any:
        return self.config.threshold(name, default)

    def repo_url(self, repo: str) -> str:
        return f"https://github.com/{self.owner}/{repo}"


def load(name: str) -> Callable[[Context], list[Finding]]:
    module = importlib.import_module(REGISTRY[name])
    return module.collect
