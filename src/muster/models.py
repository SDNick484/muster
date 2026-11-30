"""Data contract shared by collectors, state, triage, and reports.

Everything here is plain data that round-trips through JSON. Collectors
produce Finding objects; nothing downstream needs to know which collector
made one beyond the `collector` field.
"""

from __future__ import annotations

from collections.abc import Iterable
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
    evidence: small JSON-safe dict of the raw facts behind the finding. One
        key has meaning downstream: `group`, a string naming what several
        findings of one collector in one repo have in common (for vulns,
        "<ecosystem>/<package>"). Findings sharing it are still recorded one
        by one, but are shown and counted as one unit of work. See `units`.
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


def unit_key(finding: Finding) -> tuple[str, str, str]:
    """What a finding is shown and counted under: (collector, repo, group),
    or (collector, repo, key) for a finding that belongs to no group."""
    group = finding.evidence.get("group") if isinstance(finding.evidence, dict) else None
    if isinstance(group, str) and group:
        return (finding.collector, finding.repo, "group:" + group)
    return (finding.collector, finding.repo, "key:" + finding.key)


def units(findings: Iterable[Finding]) -> list[list[Finding]]:
    """Findings as units of work, in first-seen order.

    Forty advisories against one package in one repo are forty findings (so
    each can appear and resolve on its own) and one unit (one upgrade). Every
    count a human reads is a count of units; the worst member gives a unit
    its severity.
    """
    grouped: dict[tuple[str, str, str], list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(unit_key(finding), []).append(finding)
    return list(grouped.values())


def unit_severity(unit: list[Finding]) -> str:
    return max((f.severity for f in unit), key=severity_rank)


def severity_tally(findings: Iterable[Finding]) -> str:
    """'29 high, 14 medium': members by severity, worst first."""
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES) if s in counts)


def unit_title(unit: list[Finding]) -> str:
    """One line for a unit: its finding's title, or a roll-up for a group.

    "pillow 12.3.0: 43 advisories (29 high, 14 medium)"
    """
    first = unit[0]
    if len(unit) == 1:
        return first.title
    evidence = first.evidence
    name = str(evidence.get("package") or evidence.get("group") or first.key)
    versions: list[str] = []
    for finding in unit:
        installed = finding.evidence.get("installed") or []
        for version in [installed] if isinstance(installed, str) else installed:
            if str(version) not in versions:
                versions.append(str(version))
    if versions:
        name += " " + ", ".join(versions[:3]) + (", ..." if len(versions) > 3 else "")
    noun = "advisories" if first.collector == "vulns" else "findings"
    return f"{name}: {len(unit)} {noun} ({severity_tally(unit)})"


def unit_where(unit: list[Finding]) -> str:
    """Where a group is pinned and what clears it, from its evidence.

    "Pinned in uv.lock. Upgrading to 12.4.1 clears all 43." Either sentence
    is left out when the evidence does not support it.
    """
    lockfiles: set[str] = set()
    for finding in unit:
        listed = finding.evidence.get("lockfiles")
        if isinstance(listed, list):
            lockfiles.update(str(path) for path in listed)
    text = f"Pinned in {', '.join(sorted(lockfiles))}." if lockfiles else ""
    fixes = [finding.evidence.get("fixed") for finding in unit]
    if len(unit) > 1 and all(isinstance(f, list) and f for f in fixes):
        try:
            from muster.collectors.vulns import lowest_version_with_every_fix

            version = lowest_version_with_every_fix([[str(v) for v in f] for f in fixes])
        except Exception:  # noqa: BLE001 - a hint, never worth losing a brief for
            version = None
        if version:
            text += f" Upgrading to {version} clears all {len(unit)}."
    return text.strip()


@dataclass
class CollectorError:
    """A collector (or one repo within it) could not be read.

    Reported, never swallowed: a brief that silently skipped a collector
    reads as "all clear" when it is not.
    """

    collector: str
    repo: str | None  # None: the whole fleet
    message: str
    # None: everything this collector knows about `repo` is unread. A name:
    # only the findings whose key is that name, or starts with it followed by
    # one of "-", ":", "/", are unread; the collector's other checks ran.
    check: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CollectorError:
        return cls(
            collector=data["collector"],
            repo=data.get("repo"),
            message=data.get("message", ""),
            check=data.get("check"),
        )

    def covers(self, collector: str, repo: str, key: str) -> bool:
        """Whether this error leaves the finding (collector, repo, key) unread."""
        if self.collector != collector:
            return False
        if self.repo is not None and self.repo != repo:
            return False
        if self.check is None:
            return True
        return key == self.check or any(key.startswith(self.check + sep) for sep in "-:/")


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
            errors=[CollectorError.from_dict(e) for e in data.get("errors", [])],
            collectors_run=list(data.get("collectors_run", [])),
        )
