"""Data contract shared by collectors, state, triage, and reports.

Everything here is plain data that round-trips through JSON. Collectors
produce Finding objects; nothing downstream needs to know which collector
made one beyond the `collector` field.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical")


def severity_rank(severity: str) -> int:
    """Higher is worse. Unknown values sort as info."""
    try:
        return SEVERITIES.index(severity)
    except ValueError:
        return 0


@dataclass(frozen=True)
class Repo:
    name: str
    private: bool = False
    fork: bool = False
    archived: bool = False
    default_branch: str = "main"
    language: str | None = None
    pushed_at: str | None = None  # ISO 8601, UTC

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Repo:
        return cls(**{k: data[k] for k in cls.__dataclass_fields__ if k in data})


@dataclass
class Finding:
    """One fact worth a human's attention.

    key: stable within (collector, repo). The same underlying problem must
        produce the same key every night, or the new/resolved diff breaks.
        Never put a timestamp, a count, or an age in it.
    title: one line, no trailing period, states the problem.
    detail: one to three plain sentences. May contain text that came from
        GitHub (PR titles, log lines); treat it as untrusted when rendering.
    evidence: small JSON-safe dict of the raw facts behind the finding.
    url: where a human would click to see it.
    """

    collector: str
    repo: str
    key: str
    severity: str
    title: str
    detail: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    url: str | None = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")

    @property
    def id(self) -> str:
        return f"{self.collector}:{self.repo}:{self.key}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["id"] = self.id
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        return cls(**{k: data[k] for k in cls.__dataclass_fields__ if k in data})


@dataclass
class CollectorError:
    """A collector (or one repo within it) could not be read.

    Reported, never swallowed: a brief that silently skipped a collector
    reads as "all clear" when it is not.
    """

    collector: str
    repo: str | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Facts:
    generated_at: str
    owner: str
    repos: list[Repo] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[CollectorError] = field(default_factory=list)
    collectors_run: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "owner": self.owner,
            "repos": [r.to_dict() for r in self.repos],
            "findings": [f.to_dict() for f in self.findings],
            "errors": [e.to_dict() for e in self.errors],
            "collectors_run": list(self.collectors_run),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Facts:
        return cls(
            generated_at=data["generated_at"],
            owner=data["owner"],
            repos=[Repo.from_dict(r) for r in data.get("repos", [])],
            findings=[Finding.from_dict(f) for f in data.get("findings", [])],
            errors=[CollectorError(**e) for e in data.get("errors", [])],
            collectors_run=list(data.get("collectors_run", [])),
        )
