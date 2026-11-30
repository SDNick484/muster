"""Nightly history in SQLite: what is new, what persists, what got resolved.

Standard library only. The database lives at `state_dir/state.db`, in WAL
mode, and carries a schema version in `PRAGMA user_version` so later versions
can migrate it in place.

Tables (schema version 1):

    runs          one row per recorded Facts, unique on generated_at
    findings      one row per finding id ever seen, holding the latest copy,
                  whether it is open or resolved, when the current episode was
                  first seen, and how many separate episodes there have been
    run_findings  the Diff of each run: (run, finding, status) plus the copy
                  and first-seen time as of that run, so a Diff can be rebuilt
                  without Facts
    spend         the model spend ledger, timestamps normalized to UTC

Runs are expected to be recorded in time order. Recording the same
`generated_at` twice returns the stored Diff and changes nothing.
"""

from __future__ import annotations

import calendar
import json
import sqlite3
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from muster.models import CollectorError, Facts, Finding, severity_rank

SCHEMA_VERSION = 1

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

# One entry per schema version, applied in order starting after the version
# the file already has.
_MIGRATIONS: tuple[str, ...] = (_SCHEMA_V1,)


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
    *,
    collectors_run: Collection[str],
    errors: Iterable[CollectorError],
    repos: Collection[str],
) -> str:
    """Decide the fate of an open finding that this run did not report.

    Returns "resolved" or "unread". A finding is resolved only if this run
    could have seen it and did not. A repo that left the fleet takes its
    findings with it, whatever the collectors did.
    """
    if repo not in repos:
        return "resolved"
    if collector not in collectors_run:
        return "unread"
    for error in errors:
        if error.collector == collector and (error.repo is None or error.repo == repo):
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


def _sort_key(finding: Finding) -> tuple[int, str, str, str]:
    return (-severity_rank(finding.severity), finding.repo, finding.collector, finding.key)


def _snapshot(finding: Finding) -> str:
    data = finding.to_dict()
    data.pop("id", None)
    return json.dumps(data, sort_keys=True, default=str)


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

    def record_run(self, facts: Facts) -> Diff:
        db = self._db
        db.execute("BEGIN IMMEDIATE")
        try:
            existing = db.execute(
                "SELECT id FROM runs WHERE generated_at = ?", (facts.generated_at,)
            ).fetchone()
            if existing is not None:
                db.execute("ROLLBACK")
                return self._load_diff(existing["id"])
            diff = self._record(facts)
            db.execute("COMMIT")
            return diff
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise

    def _record(self, facts: Facts) -> Diff:
        db = self._db
        at = facts.generated_at
        baseline = db.execute("SELECT 1 FROM runs LIMIT 1").fetchone() is None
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
                collectors_run=facts.collectors_run,
                errors=facts.errors,
                repos=repo_names,
            )
            if fate == "resolved":
                db.execute(
                    "UPDATE findings SET status = 'resolved', resolved_at = ? WHERE id = ?",
                    (at, finding_id),
                )
                diff.resolved.append(stored)
            else:
                diff.unread.append(stored)
            diff.first_seen[finding_id] = row["first_seen"]

        for group in (diff.new, diff.persisting, diff.resolved, diff.unread):
            group.sort(key=_sort_key)

        run_id = db.execute(
            "INSERT INTO runs (generated_at, owner, baseline, collectors_run, repo_count,"
            " error_count) VALUES (?, ?, ?, ?, ?, ?)",
            (
                at,
                facts.owner,
                int(baseline),
                json.dumps(list(facts.collectors_run)),
                len(facts.repos),
                len(facts.errors),
            ),
        ).lastrowid
        rows = [
            (run_id, finding.id, status, diff.first_seen[finding.id], _snapshot(finding))
            for status, group in (
                ("new", diff.new),
                ("persisting", diff.persisting),
                ("resolved", diff.resolved),
                ("unread", diff.unread),
            )
            for finding in group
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

    def _load_diff(self, run_id: int) -> Diff:
        run = self._db.execute("SELECT baseline FROM runs WHERE id = ?", (run_id,)).fetchone()
        diff = Diff(baseline=bool(run["baseline"]))
        groups = {
            "new": diff.new,
            "persisting": diff.persisting,
            "resolved": diff.resolved,
            "unread": diff.unread,
        }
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

    def spend_rows(self, limit: int = 60) -> list[dict]:
        rows = self._db.execute(
            "SELECT at, kind, model, cost_usd, input_tokens, output_tokens, turns"
            " FROM spend ORDER BY at DESC, id DESC LIMIT ?",
            (limit,),
        )
        return [dict(row) for row in rows]

    def close(self) -> None:
        self._db.close()
