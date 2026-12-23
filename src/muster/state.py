"""Nightly history in SQLite: what is new, what persists, what got resolved.

Standard library only. The database lives at `state_dir/state.db`, in WAL
mode, and carries a schema version in `PRAGMA user_version` so later versions
can migrate it in place.

Tables (schema version 3):

    runs          one row per recorded Facts, unique on generated_at, with a
                  digest of those Facts and whether a brief was delivered
    findings      one row per finding id ever seen, holding the latest copy,
                  whether it is open, resolved, or departed (its repo left the
                  fleet), when the current episode was first seen, and how
                  many separate episodes there have been
    run_findings  the Diff of each run: (run, finding, status) plus the copy
                  and first-seen time as of that run, so a Diff can be rebuilt
                  without Facts
    spend         the model spend ledger, timestamps normalized to UTC
    agent_brief   at most one row: the last brief the agent wrote and what was
                  open when it did (see muster.gate)

Runs must be recorded in time order: a run earlier than the latest stored one
is refused. Recording the same Facts twice returns the stored Diff and changes
nothing; different Facts under an already recorded `generated_at` are refused.

A run is recorded before its brief exists, so a run carries a `briefed` flag:
`record_run(facts, briefed=False)` followed by `mark_briefed` once the brief
is on disk. When the latest run was never
briefed (the process died in between), the next run reports against the last
briefed one instead: what the lost run called new is new again, and what it
resolved is listed again, so no news is dropped.
"""

from __future__ import annotations

import calendar
import hashlib
import json
import sqlite3
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from muster.models import CollectorError, Facts, Finding, severity_rank

SCHEMA_VERSION = 3

# How many runs keep their per-finding diff rows. Older runs keep their
# summary row in `runs`; the findings table is never pruned.
KEEP_RUN_DIFFS = 60

_SCHEMA_V1 = """
CREATE TABLE runs (
    id             INTEGER PRIMARY KEY,
    generated_at   TEXT NOT NULL UNIQUE,
    owner          TEXT NOT NULL,
    baseline       INTEGER NOT NULL DEFAULT 0,
    collectors_run TEXT NOT NULL DEFAULT '[]',
    repo_count     INTEGER NOT NULL DEFAULT 0,
    error_count    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE findings (
    id               TEXT PRIMARY KEY,
    collector        TEXT NOT NULL,
    repo             TEXT NOT NULL,
    key              TEXT NOT NULL,
    severity         TEXT NOT NULL,
    title            TEXT NOT NULL,
    detail           TEXT NOT NULL DEFAULT '',
    evidence         TEXT NOT NULL DEFAULT '{}',
    url              TEXT,
    status           TEXT NOT NULL CHECK (status IN ('open', 'resolved')),
    first_seen       TEXT NOT NULL,
    first_ever_seen  TEXT NOT NULL,
    last_seen        TEXT NOT NULL,
    resolved_at      TEXT,
    occurrences      INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX findings_status ON findings (status);

CREATE TABLE run_findings (
    run_id      INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    finding_id  TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('new', 'persisting', 'resolved', 'unread')),
    first_seen  TEXT NOT NULL,
    snapshot    TEXT NOT NULL,
    PRIMARY KEY (run_id, finding_id)
);

CREATE TABLE spend (
    id            INTEGER PRIMARY KEY,
    at            TEXT NOT NULL,
    kind          TEXT NOT NULL,
    model         TEXT NOT NULL,
    cost_usd      REAL NOT NULL,
    input_tokens  INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    turns         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX spend_at ON spend (at);
"""

# Version 2: a facts digest and a briefed flag on runs (runs recorded before
# this are presumed briefed), and the 'departed' status. SQLite cannot alter a
# CHECK constraint, so the two tables that carry one are rebuilt.
_SCHEMA_V2 = """
ALTER TABLE runs ADD COLUMN digest TEXT;
ALTER TABLE runs ADD COLUMN briefed INTEGER NOT NULL DEFAULT 0;
UPDATE runs SET briefed = 1;

CREATE TABLE findings_v2 (
    id               TEXT PRIMARY KEY,
    collector        TEXT NOT NULL,
    repo             TEXT NOT NULL,
    key              TEXT NOT NULL,
    severity         TEXT NOT NULL,
    title            TEXT NOT NULL,
    detail           TEXT NOT NULL DEFAULT '',
    evidence         TEXT NOT NULL DEFAULT '{}',
    url              TEXT,
    status           TEXT NOT NULL CHECK (status IN ('open', 'resolved', 'departed')),
    first_seen       TEXT NOT NULL,
    first_ever_seen  TEXT NOT NULL,
    last_seen        TEXT NOT NULL,
    resolved_at      TEXT,
    occurrences      INTEGER NOT NULL DEFAULT 1
);
INSERT INTO findings_v2 SELECT id, collector, repo, key, severity, title, detail, evidence,
    url, status, first_seen, first_ever_seen, last_seen, resolved_at, occurrences FROM findings;
DROP TABLE findings;
ALTER TABLE findings_v2 RENAME TO findings;
CREATE INDEX findings_status ON findings (status);

CREATE TABLE run_findings_v2 (
    run_id      INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    finding_id  TEXT NOT NULL,
    status      TEXT NOT NULL
                CHECK (status IN ('new', 'persisting', 'resolved', 'unread', 'departed')),
    first_seen  TEXT NOT NULL,
    snapshot    TEXT NOT NULL,
    PRIMARY KEY (run_id, finding_id)
);
INSERT INTO run_findings_v2 SELECT run_id, finding_id, status, first_seen, snapshot
    FROM run_findings;
DROP TABLE run_findings;
ALTER TABLE run_findings_v2 RENAME TO run_findings;
"""

# Version 3: the last agent brief, to carry forward on a quiet night.
_SCHEMA_V3 = """
CREATE TABLE agent_brief (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    at      TEXT NOT NULL,
    covered TEXT NOT NULL,
    brief   TEXT NOT NULL
);
"""

# One entry per schema version, applied in order starting after the version
# the file already has.
_MIGRATIONS: tuple[str, ...] = (_SCHEMA_V1, _SCHEMA_V2, _SCHEMA_V3)

_DIFF_GROUPS = ("new", "persisting", "resolved", "unread", "departed")


class StateError(Exception):
    pass


@dataclass
class Diff:
    new: list[Finding] = field(default_factory=list)
    persisting: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)  # as last seen
    # finding id -> ISO time first seen, for every finding in the lists here
    first_seen: dict[str, str] = field(default_factory=dict)
    # known findings that could not be re-checked this run; still open
    unread: list[Finding] = field(default_factory=list)
    # True for the first run ever recorded: everything is "new" only because
    # there was nothing to compare against.
    baseline: bool = False
    # closed because their repo is no longer in the fleet (aged out, renamed,
    # archived, excluded). Not fixes, so never in `resolved`.
    departed: list[Finding] = field(default_factory=list)
    # What the accept rules hold back (muster.accept.Accepted). Never stored:
    # State knows nothing of the rules, and muster.accept.apply fills this in.
    accepted: list[Any] = field(default_factory=list)


@dataclass
class SpendSummary:
    month: str  # "2026-11"
    month_to_date_usd: float
    monthly_budget_usd: float
    runs_this_month: int
    last_run_usd: float | None
    projected_month_usd: float  # month to date scaled to the full month


def resolution(
    collector: str,
    repo: str,
    key: str,
    *,
    collectors_run: Collection[str],
    errors: Iterable[CollectorError],
    repos: Collection[str],
) -> str:
    """Decide the fate of an open finding that this run did not report.

    Returns "departed", "unread", or "resolved".

    - departed: the repo is no longer in the fleet. Its findings are closed
      whatever the collectors did, but nothing was fixed.
    - unread: this run could not have seen the finding. Its collector did not
      run, or a CollectorError covers it: one with no `check` covers every
      finding of that collector for its repo (all repos when repo is None);
      one with a `check` covers only keys equal to the check or starting with
      it followed by "-", ":", or "/".
    - resolved: this run could have seen it and did not.
    """
    if repo not in repos:
        return "departed"
    if collector not in collectors_run:
        return "unread"
    if any(error.covers(collector, repo, key) for error in errors):
        return "unread"
    return "resolved"


def project_month(month_to_date_usd: float, now: datetime) -> float:
    """Scale month-to-date spend to the whole month by whole days elapsed.

    Today counts as elapsed, so the divisor is never zero and one run on day
    one projects to one run a day. An empty month projects to zero.
    """
    if month_to_date_usd <= 0:
        return 0.0
    now = _as_utc(now)
    days_in_month = calendar.monthrange(now.year, now.month)[1]
    return month_to_date_usd / now.day * days_in_month


def _as_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        return moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def _normalize_time(text: str) -> str:
    return _as_utc(datetime.fromisoformat(text)).isoformat(timespec="seconds")


def _when(text: str) -> datetime:
    try:
        return _as_utc(datetime.fromisoformat(text))
    except ValueError as exc:
        raise StateError(f"generated_at is not an ISO 8601 time: {text!r}") from exc


def facts_digest(facts: Facts) -> str:
    """Identifies the content of one run, to tell a retry from a collision."""
    text = json.dumps(facts.to_dict(), sort_keys=True, default=str)
    return hashlib.sha256(text.encode()).hexdigest()


def _sort_key(finding: Finding) -> tuple[int, str, str, str]:
    return (-severity_rank(finding.severity), finding.repo, finding.collector, finding.key)


def _snapshot(finding: Finding) -> str:
    data = finding.to_dict()
    data.pop("id", None)
    return json.dumps(data, sort_keys=True, default=str)


def _group_of(finding: Finding) -> tuple[str, str, str]:
    return (finding.collector, finding.repo, str(finding.evidence.get("group") or ""))


def _advisory_ids(finding: Finding) -> set[str]:
    """Every id a grouped finding is known by; empty when it has no group."""
    evidence = finding.evidence
    if not evidence.get("group"):
        return set()
    aliases = evidence.get("aliases")
    ids = {evidence.get("advisory"), *(aliases if isinstance(aliases, list) else [])}
    return {str(i) for i in ids if i}


def _finding_from_row(row: sqlite3.Row) -> Finding:
    return Finding(
        collector=row["collector"],
        repo=row["repo"],
        key=row["key"],
        severity=row["severity"],
        title=row["title"],
        detail=row["detail"],
        evidence=json.loads(row["evidence"]),
        url=row["url"],
    )


class State:
    def __init__(self, path: Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Autocommit mode: transactions are opened explicitly below.
        self._db = sqlite3.connect(path, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA busy_timeout=5000")
        self._migrate()

    def _migrate(self) -> None:
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise StateError(
                f"state database is schema version {version}; "
                f"this muster understands up to {SCHEMA_VERSION}"
            )
        while version < SCHEMA_VERSION:
            # executescript commits any open transaction first, so wrap each
            # step in its own BEGIN/COMMIT inside the script.
            self._db.executescript(
                f"BEGIN IMMEDIATE;\n{_MIGRATIONS[version]}\n"
                f"PRAGMA user_version = {version + 1};\nCOMMIT;"
            )
            version += 1

    # -- runs ---------------------------------------------------------------

    def record_run(self, facts: Facts, *, briefed: bool = True) -> Diff:
        """Record one run and return its Diff.

        Pass briefed=False when the brief is still to be produced, and call
        mark_briefed once it is on disk. Until then the run counts as unread
        by the human: see the module docstring.
        """
        db = self._db
        db.execute("BEGIN IMMEDIATE")
        try:
            existing = db.execute(
                "SELECT id, digest FROM runs WHERE generated_at = ?", (facts.generated_at,)
            ).fetchone()
            if existing is not None:
                db.execute("ROLLBACK")
                # Rows from schema version 1 have no digest to compare.
                if existing["digest"] not in (None, facts_digest(facts)):
                    raise StateError(
                        f"a different run is already recorded for {facts.generated_at};"
                        " refusing to brief these facts against that run's diff"
                    )
                return self._load_diff(existing["id"])
            diff = self._record(facts, briefed)
            db.execute("COMMIT")
            return diff
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise

    def _record(self, facts: Facts, briefed: bool) -> Diff:
        db = self._db
        at = facts.generated_at
        latest = db.execute(
            "SELECT id, generated_at, briefed FROM runs ORDER BY generated_at DESC, id DESC LIMIT 1"
        ).fetchone()
        baseline = latest is None
        if latest is not None and _when(at) < _when(latest["generated_at"]):
            raise StateError(
                f"this run ({at}) is earlier than the latest recorded run"
                f" ({latest['generated_at']}); runs must be recorded in time order"
            )
        known = {row["id"]: row for row in db.execute("SELECT * FROM findings")}
        diff = Diff(baseline=baseline)

        current: dict[str, Finding] = {}
        for finding in facts.findings:
            current[finding.id] = finding  # a repeated id keeps the last copy

        for finding_id, finding in current.items():
            row = known.get(finding_id)
            copy = (
                finding.severity,
                finding.title,
                finding.detail,
                json.dumps(finding.evidence, sort_keys=True, default=str),
                finding.url,
            )
            if row is None:
                db.execute(
                    "INSERT INTO findings (id, collector, repo, key, severity, title, detail,"
                    " evidence, url, status, first_seen, first_ever_seen, last_seen, occurrences)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, 1)",
                    (finding_id, finding.collector, finding.repo, finding.key, *copy, at, at, at),
                )
                diff.new.append(finding)
                diff.first_seen[finding_id] = at
            elif row["status"] == "departed":
                # Its repo is back in the fleet. Nothing was fixed in between,
                # so this is the same episode with its original age, but it is
                # news to a reader who was told it had left.
                db.execute(
                    "UPDATE findings SET severity = ?, title = ?, detail = ?, evidence = ?,"
                    " url = ?, last_seen = ?, status = 'open', resolved_at = NULL WHERE id = ?",
                    (*copy, at, finding_id),
                )
                diff.new.append(finding)
                diff.first_seen[finding_id] = row["first_seen"]
            elif row["status"] == "open":
                db.execute(
                    "UPDATE findings SET severity = ?, title = ?, detail = ?, evidence = ?,"
                    " url = ?, last_seen = ? WHERE id = ?",
                    (*copy, at, finding_id),
                )
                diff.persisting.append(finding)
                diff.first_seen[finding_id] = row["first_seen"]
            else:
                # Back after being resolved: a new episode. The earlier ones
                # stay counted in occurrences and dated by first_ever_seen.
                db.execute(
                    "UPDATE findings SET severity = ?, title = ?, detail = ?, evidence = ?,"
                    " url = ?, last_seen = ?, status = 'open', first_seen = ?,"
                    " resolved_at = NULL, occurrences = occurrences + 1 WHERE id = ?",
                    (*copy, at, at, finding_id),
                )
                diff.new.append(finding)
                diff.first_seen[finding_id] = at

        repo_names = {repo.name for repo in facts.repos}
        for finding_id, row in known.items():
            if row["status"] != "open" or finding_id in current:
                continue
            stored = _finding_from_row(row)
            fate = resolution(
                stored.collector,
                stored.repo,
                stored.key,
                collectors_run=facts.collectors_run,
                errors=facts.errors,
                repos=repo_names,
            )
            if fate == "unread":
                diff.unread.append(stored)
            else:
                db.execute(
                    "UPDATE findings SET status = ?, resolved_at = ? WHERE id = ?",
                    (fate, at, finding_id),
                )
                (diff.resolved if fate == "resolved" else diff.departed).append(stored)
            diff.first_seen[finding_id] = row["first_seen"]

        self._continue_renamed(diff)

        if latest is not None and not latest["briefed"]:
            self._carry_unbriefed(diff, self._load_diff(latest["id"]), set(current))

        for name in _DIFF_GROUPS:
            getattr(diff, name).sort(key=_sort_key)

        run_id = db.execute(
            "INSERT INTO runs (generated_at, owner, baseline, collectors_run, repo_count,"
            " error_count, digest, briefed) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                at,
                facts.owner,
                int(diff.baseline),
                json.dumps(list(facts.collectors_run)),
                len(facts.repos),
                len(facts.errors),
                facts_digest(facts),
                int(briefed),
            ),
        ).lastrowid
        rows = [
            (run_id, finding.id, name, diff.first_seen[finding.id], _snapshot(finding))
            for name in _DIFF_GROUPS
            for finding in getattr(diff, name)
        ]
        db.executemany(
            "INSERT INTO run_findings (run_id, finding_id, status, first_seen, snapshot)"
            " VALUES (?, ?, ?, ?, ?)",
            rows,
        )
        db.execute(
            "DELETE FROM run_findings WHERE run_id NOT IN"
            " (SELECT id FROM runs ORDER BY generated_at DESC, id DESC LIMIT ?)",
            (KEEP_RUN_DIFFS,),
        )
        return diff

    def _continue_renamed(self, diff: Diff) -> None:
        """Treat a finding that only changed its key as the same finding.

        An advisory is keyed by its canonical id, and that id can change when
        a database adds an alias (a CVE gains a GHSA id). The same night then
        shows one finding resolved and one new for the same package. When a
        new and a resolved finding share collector, repo, and
        `evidence["group"]`, and their id sets (`advisory` plus `aliases`)
        overlap, the new one continues the old: it keeps the age and is
        reported as neither new nor resolved.
        """
        db = self._db
        candidates: dict[tuple[str, str, str], list[Finding]] = {}
        for old in diff.resolved:
            if _advisory_ids(old):
                candidates.setdefault(_group_of(old), []).append(old)
        for fresh in list(diff.new):
            ids = _advisory_ids(fresh)
            pool = candidates.get(_group_of(fresh), []) if ids else []
            old = next((c for c in pool if ids & _advisory_ids(c)), None)
            if old is None:
                continue
            pool.remove(old)
            was = db.execute(
                "SELECT first_seen, first_ever_seen, occurrences FROM findings WHERE id = ?",
                (old.id,),
            ).fetchone()
            now = db.execute(
                "SELECT first_ever_seen FROM findings WHERE id = ?", (fresh.id,)
            ).fetchone()
            db.execute(
                "UPDATE findings SET first_seen = ?, first_ever_seen = ?, occurrences = ?"
                " WHERE id = ?",
                (
                    was["first_seen"],
                    min(was["first_ever_seen"], now["first_ever_seen"]),
                    was["occurrences"],
                    fresh.id,
                ),
            )
            db.execute("DELETE FROM findings WHERE id = ?", (old.id,))
            diff.new.remove(fresh)
            diff.resolved.remove(old)
            diff.persisting.append(fresh)
            diff.first_seen[fresh.id] = was["first_seen"]
            del diff.first_seen[old.id]

    @staticmethod
    def _carry_unbriefed(diff: Diff, lost: Diff, current: set[str]) -> None:
        """Fold in the Diff of a run whose brief was never delivered.

        `diff` was computed against that run; the reader last saw the run
        before it. So what the lost run called new and is still here is new,
        what it called new and is gone already was never news, and what it
        closed is still to be announced unless it has come back.
        """
        unannounced = {finding.id for finding in lost.new}
        diff.new += [f for f in diff.persisting if f.id in unannounced]
        diff.persisting = [f for f in diff.persisting if f.id not in unannounced]
        diff.resolved = [f for f in diff.resolved if f.id not in unannounced]
        diff.departed = [f for f in diff.departed if f.id not in unannounced]
        for name in ("resolved", "departed"):
            for finding in getattr(lost, name):
                if finding.id not in current and finding.id not in diff.first_seen:
                    getattr(diff, name).append(finding)
                    diff.first_seen[finding.id] = lost.first_seen[finding.id]
        listed = {f.id for name in _DIFF_GROUPS for f in getattr(diff, name)}
        diff.first_seen = {k: v for k, v in diff.first_seen.items() if k in listed}
        diff.baseline = diff.baseline or lost.baseline

    def _load_diff(self, run_id: int) -> Diff:
        run = self._db.execute("SELECT baseline FROM runs WHERE id = ?", (run_id,)).fetchone()
        diff = Diff(baseline=bool(run["baseline"]))
        groups = {name: getattr(diff, name) for name in _DIFF_GROUPS}
        for row in self._db.execute(
            "SELECT finding_id, status, first_seen, snapshot FROM run_findings WHERE run_id = ?",
            (run_id,),
        ):
            finding = Finding.from_dict(json.loads(row["snapshot"]))
            groups[row["status"]].append(finding)
            diff.first_seen[row["finding_id"]] = row["first_seen"]
        for group in groups.values():
            group.sort(key=_sort_key)
        return diff

    def last_diff(self) -> Diff | None:
        row = self._db.execute(
            "SELECT id FROM runs ORDER BY generated_at DESC, id DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        return self._load_diff(row["id"])

    def latest_run(self) -> dict[str, Any] | None:
        """{"generated_at", "briefed"} of the most recent run, or None."""
        row = self._db.execute(
            "SELECT generated_at, briefed FROM runs ORDER BY generated_at DESC, id DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        return {"generated_at": row["generated_at"], "briefed": bool(row["briefed"])}

    def mark_briefed(self, generated_at: str) -> None:
        """The brief for this run is on disk; later runs may count it as read."""
        self._db.execute("UPDATE runs SET briefed = 1 WHERE generated_at = ?", (generated_at,))

    def history(self, finding_id: str) -> dict[str, Any] | None:
        """Lifetime facts about one finding id, or None if it was never seen.

        occurrences counts separate open episodes: 1 for a finding that has
        only ever been open once, 2 after it resolved and came back, and so on.
        """
        row = self._db.execute(
            "SELECT status, first_seen, first_ever_seen, last_seen, resolved_at, occurrences"
            " FROM findings WHERE id = ?",
            (finding_id,),
        ).fetchone()
        return dict(row) if row is not None else None

    # -- the last agent brief -----------------------------------------------

    def save_agent_brief(self, at: str, covered: dict[str, str], brief: dict[str, Any]) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO agent_brief (id, at, covered, brief) VALUES (1, ?, ?, ?)",
            (at, json.dumps(covered), json.dumps(brief)),
        )

    def agent_brief(self) -> tuple[str, dict[str, str], dict[str, Any]] | None:
        """(at, covered, brief) as last saved, or None."""
        row = self._db.execute("SELECT at, covered, brief FROM agent_brief").fetchone()
        if row is None:
            return None
        return row["at"], json.loads(row["covered"]), json.loads(row["brief"])

    # -- spend --------------------------------------------------------------

    def record_spend(
        self,
        *,
        at: str,
        kind: str,
        model: str,
        cost_usd: float,
        input_tokens: int,
        output_tokens: int,
        turns: int,
    ) -> None:
        self._db.execute(
            "INSERT INTO spend (at, kind, model, cost_usd, input_tokens, output_tokens, turns)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                _normalize_time(at),
                kind,
                model,
                float(cost_usd),
                int(input_tokens),
                int(output_tokens),
                int(turns),
            ),
        )

    def spend_summary(self, now: datetime, monthly_budget_usd: float) -> SpendSummary:
        now = _as_utc(now)
        month = now.strftime("%Y-%m")
        total, runs = self._db.execute(
            "SELECT COALESCE(SUM(cost_usd), 0.0), COUNT(*) FROM spend WHERE substr(at, 1, 7) = ?",
            (month,),
        ).fetchone()
        last = self._db.execute(
            "SELECT cost_usd FROM spend ORDER BY at DESC, id DESC LIMIT 1"
        ).fetchone()
        return SpendSummary(
            month=month,
            month_to_date_usd=float(total),
            monthly_budget_usd=float(monthly_budget_usd),
            runs_this_month=int(runs),
            last_run_usd=float(last["cost_usd"]) if last is not None else None,
            projected_month_usd=project_month(float(total), now),
        )

    def committed_usd(self, now: datetime, unpriced_usd: float) -> float:
        """This month's spend for checking a cap: a run that never reported
        its cost counts as `unpriced_usd`, the most it could have been."""
        return self._db.execute(
            "SELECT COALESCE(SUM(CASE WHEN kind LIKE '%-unpriced' THEN MAX(cost_usd, ?)"
            " ELSE cost_usd END), 0.0) FROM spend WHERE substr(at, 1, 7) = ?",
            (float(unpriced_usd), _as_utc(now).strftime("%Y-%m")),
        ).fetchone()[0]

    def spend_rows(self, limit: int = 60) -> list[dict]:
        rows = self._db.execute(
            "SELECT at, kind, model, cost_usd, input_tokens, output_tokens, turns"
            " FROM spend ORDER BY at DESC, id DESC LIMIT ?",
            (limit,),
        )
        return [dict(row) for row in rows]

    def close(self) -> None:
        self._db.close()
