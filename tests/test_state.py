from __future__ import annotations

import sqlite3
from datetime import UTC, datetime

import pytest

from muster.models import CollectorError, Facts, Finding, Repo
from muster.state import SCHEMA_VERSION, State, StateError, project_month, resolution

NIGHT1 = "2026-11-01T06:00:00+00:00"
NIGHT2 = "2026-11-02T06:00:00+00:00"
NIGHT3 = "2026-11-03T06:00:00+00:00"
NIGHT4 = "2026-11-04T06:00:00+00:00"
ALL = ["ci", "backlog", "deps", "vulns", "actions", "settings"]


def finding(collector="ci", repo="widget", key="red:main", severity="high", **kw) -> Finding:
    kw.setdefault("title", f"{collector} problem in {repo}")
    return Finding(collector=collector, repo=repo, key=key, severity=severity, **kw)


def facts(at, findings=(), *, repos=("widget", "gadget"), errors=(), collectors=ALL) -> Facts:
    return Facts(
        generated_at=at,
        owner="octo",
        repos=[Repo(name=n) for n in repos],
        findings=list(findings),
        errors=list(errors),
        collectors_run=list(collectors),
    )


@pytest.fixture
def state(tmp_path):
    s = State(tmp_path / "state" / "state.db")
    yield s
    s.close()


def ids(findings) -> list[str]:
    return sorted(f.id for f in findings)


# -- the resolution rule, branch by branch ----------------------------------


def test_resolution_seen_and_gone_is_resolved():
    assert resolution("ci", "widget", collectors_run=ALL, errors=[], repos={"widget"}) == "resolved"


def test_resolution_collector_not_run_is_unread():
    got = resolution("ci", "widget", collectors_run=["deps"], errors=[], repos={"widget"})
    assert got == "unread"


def test_resolution_fleet_wide_error_is_unread():
    errors = [CollectorError("ci", None, "crashed")]
    assert resolution("ci", "widget", collectors_run=ALL, errors=errors, repos={"widget"}) == (
        "unread"
    )


def test_resolution_error_for_same_repo_is_unread():
    errors = [CollectorError("ci", "widget", "403")]
    assert resolution("ci", "widget", collectors_run=ALL, errors=errors, repos={"widget"}) == (
        "unread"
    )


def test_resolution_error_for_other_repo_or_collector_does_not_block():
    errors = [CollectorError("ci", "gadget", "403"), CollectorError("deps", None, "crashed")]
    got = resolution("ci", "widget", collectors_run=ALL, errors=errors, repos={"widget", "gadget"})
    assert got == "resolved"


def test_resolution_repo_gone_is_resolved_even_if_unreadable():
    errors = [CollectorError("ci", None, "crashed")]
    assert resolution("ci", "widget", collectors_run=[], errors=errors, repos={"gadget"}) == (
        "resolved"
    )


# -- record_run ---------------------------------------------------------------


def test_first_run_is_all_new_and_flagged_baseline(state):
    diff = state.record_run(facts(NIGHT1, [finding(), finding(repo="gadget")]))
    assert ids(diff.new) == ["ci:gadget:red:main", "ci:widget:red:main"]
    assert diff.persisting == diff.resolved == diff.unread == []
    assert diff.baseline is True
    assert diff.first_seen == {"ci:gadget:red:main": NIGHT1, "ci:widget:red:main": NIGHT1}


def test_second_run_new_persisting_resolved(state):
    state.record_run(facts(NIGHT1, [finding(), finding(collector="deps", key="no-config")]))
    diff = state.record_run(facts(NIGHT2, [finding(), finding(collector="vulns", key="x")]))
    assert diff.baseline is False
    assert ids(diff.new) == ["vulns:widget:x"]
    assert ids(diff.persisting) == ["ci:widget:red:main"]
    assert ids(diff.resolved) == ["deps:widget:no-config"]
    assert diff.first_seen["ci:widget:red:main"] == NIGHT1
    assert diff.first_seen["vulns:widget:x"] == NIGHT2
    assert diff.first_seen["deps:widget:no-config"] == NIGHT1


def test_collector_not_run_leaves_finding_open_and_unread(state):
    state.record_run(facts(NIGHT1, [finding()]))
    diff = state.record_run(facts(NIGHT2, [], collectors=["deps"]))
    assert diff.resolved == []
    assert ids(diff.unread) == ["ci:widget:red:main"]
    assert state.history("ci:widget:red:main")["status"] == "open"
    # Seen again the night after: it persisted, it is not new.
    diff = state.record_run(facts(NIGHT3, [finding()]))
    assert ids(diff.persisting) == ["ci:widget:red:main"]
    assert diff.first_seen["ci:widget:red:main"] == NIGHT1


@pytest.mark.parametrize("error_repo", [None, "widget"])
def test_collector_error_leaves_finding_unread(state, error_repo):
    state.record_run(facts(NIGHT1, [finding()]))
    errors = [CollectorError("ci", error_repo, "boom")]
    diff = state.record_run(facts(NIGHT2, [], errors=errors))
    assert diff.resolved == []
    assert ids(diff.unread) == ["ci:widget:red:main"]


def test_error_for_another_repo_does_not_block_resolution(state):
    state.record_run(facts(NIGHT1, [finding()]))
    diff = state.record_run(facts(NIGHT2, [], errors=[CollectorError("ci", "gadget", "boom")]))
    assert ids(diff.resolved) == ["ci:widget:red:main"]
    assert diff.unread == []


def test_repo_dropped_from_fleet_resolves_its_findings(state):
    state.record_run(facts(NIGHT1, [finding()]))
    diff = state.record_run(facts(NIGHT2, [], repos=["gadget"], collectors=[]))
    assert ids(diff.resolved) == ["ci:widget:red:main"]
    assert diff.unread == []


def test_resolved_finding_that_returns_is_new_with_history_kept(state):
    state.record_run(facts(NIGHT1, [finding()]))
    state.record_run(facts(NIGHT2, []))
    assert state.history("ci:widget:red:main")["resolved_at"] == NIGHT2
    diff = state.record_run(facts(NIGHT3, [finding()]))
    assert ids(diff.new) == ["ci:widget:red:main"]
    assert diff.persisting == []
    assert diff.first_seen["ci:widget:red:main"] == NIGHT3
    history = state.history("ci:widget:red:main")
    assert history["occurrences"] == 2
    assert history["first_ever_seen"] == NIGHT1
    assert history["first_seen"] == NIGHT3
    assert history["status"] == "open"
    assert history["resolved_at"] is None
    assert state.history("ci:widget:never") is None


def test_stored_copy_is_updated_and_resolved_returns_last_copy(state):
    state.record_run(facts(NIGHT1, [finding(title="red for 1 day", url="https://example.com/1")]))
    later = finding(
        title="red for 2 days",
        severity="critical",
        detail="still red",
        evidence={"run": 7},
        url="https://example.com/2",
    )
    diff = state.record_run(facts(NIGHT2, [later]))
    assert diff.persisting[0].title == "red for 2 days"
    diff = state.record_run(facts(NIGHT3, []))
    (gone,) = diff.resolved
    assert gone == later


def test_record_run_is_idempotent_for_the_same_generated_at(state):
    state.record_run(facts(NIGHT1, [finding(), finding(collector="deps", key="no-config")]))
    night2 = facts(NIGHT2, [finding(), finding(collector="vulns", key="x")])
    first = state.record_run(night2)
    second = state.record_run(night2)
    assert second == first
    assert ids(second.new) == ["vulns:widget:x"]
    assert ids(second.resolved) == ["deps:widget:no-config"]
    db = sqlite3.connect(state._db.execute("PRAGMA database_list").fetchone()[2])
    assert db.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 2
    assert db.execute(
        "SELECT occurrences FROM findings WHERE id = 'vulns:widget:x'"
    ).fetchone() == (1,)
    db.close()


def test_idempotent_first_run_stays_baseline(state):
    night1 = facts(NIGHT1, [finding()])
    assert state.record_run(night1) == state.record_run(night1)
    assert state.record_run(night1).baseline is True


def test_duplicate_ids_in_facts_do_not_break_the_run(state):
    diff = state.record_run(facts(NIGHT1, [finding(title="a"), finding(title="b")]))
    assert [f.title for f in diff.new] == ["b"]


def test_last_diff_round_trip(state, tmp_path):
    assert state.last_diff() is None
    state.record_run(
        facts(
            NIGHT1,
            [
                finding(),
                finding(collector="deps", key="no-config", severity="low"),
                finding(collector="vulns", key="x", severity="critical", evidence={"a": [1, 2]}),
            ],
        )
    )
    assert state.last_diff().baseline is True
    diff = state.record_run(
        facts(
            NIGHT2,
            [finding(), finding(collector="actions", key="unpinned", severity="medium")],
            errors=[CollectorError("vulns", None, "OSV down")],
        )
    )
    assert ids(diff.unread) == ["vulns:widget:x"]
    assert ids(diff.resolved) == ["deps:widget:no-config"]
    assert state.last_diff() == diff
    state.close()
    reopened = State(tmp_path / "state" / "state.db")
    try:
        assert reopened.last_diff() == diff
    finally:
        reopened.close()


def test_diff_lists_are_sorted_worst_first(state):
    diff = state.record_run(
        facts(
            NIGHT1,
            [
                finding(severity="low", key="a"),
                finding(severity="critical", key="b"),
                finding(severity="medium", key="c", repo="gadget"),
            ],
        )
    )
    assert [f.severity for f in diff.new] == ["critical", "medium", "low"]


# -- schema -------------------------------------------------------------------


def test_schema_version_and_wal(state, tmp_path):
    assert state._db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert state._db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_newer_schema_is_refused(tmp_path):
    path = tmp_path / "state.db"
    State(path).close()
    db = sqlite3.connect(path)
    db.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    db.close()
    with pytest.raises(StateError):
        State(path)


# -- spend --------------------------------------------------------------------


def spend(state, at, cost):
    state.record_spend(
        at=at,
        kind="triage",
        model="claude-test",
        cost_usd=cost,
        input_tokens=1000,
        output_tokens=100,
        turns=3,
    )


def test_spend_summary_empty(state):
    summary = state.spend_summary(datetime(2026, 11, 1, 0, 5, tzinfo=UTC), 100.0)
    assert summary.month == "2026-11"
    assert summary.month_to_date_usd == 0.0
    assert summary.runs_this_month == 0
    assert summary.last_run_usd is None
    assert summary.projected_month_usd == 0.0
    assert summary.monthly_budget_usd == 100.0


def test_spend_across_a_month_boundary(state):
    spend(state, "2026-10-30T06:00:00+00:00", 0.50)
    spend(state, "2026-10-31T06:00:00+00:00", 0.70)
    spend(state, "2026-11-01T06:00:00+00:00", 0.30)
    spend(state, "2026-11-02T06:00:00+00:00", 0.40)
    spend(state, "2026-11-03T06:00:00+00:00", 0.20)

    november = state.spend_summary(datetime(2026, 11, 3, 7, 0, tzinfo=UTC), 20.0)
    assert november.month == "2026-11"
    assert november.runs_this_month == 3
    assert november.month_to_date_usd == pytest.approx(0.90)
    assert november.last_run_usd == pytest.approx(0.20)
    # 0.90 over 3 days of a 30 day month.
    assert november.projected_month_usd == pytest.approx(9.0)

    october = state.spend_summary(datetime(2026, 10, 31, 23, 59, tzinfo=UTC), 20.0)
    assert october.month == "2026-10"
    assert october.runs_this_month == 2
    assert october.month_to_date_usd == pytest.approx(1.20)
    assert october.projected_month_usd == pytest.approx(1.20)


def test_spend_month_boundary_is_utc(state):
    # 23:30 on Oct 31 at UTC-8 is already November in UTC.
    spend(state, "2026-10-31T23:30:00-08:00", 1.00)
    # 00:30 on Nov 1 at UTC+2 is still October in UTC.
    spend(state, "2026-11-01T00:30:00+02:00", 2.00)
    november = state.spend_summary(datetime(2026, 11, 1, 12, 0, tzinfo=UTC), 50.0)
    assert november.month_to_date_usd == pytest.approx(1.00)
    assert november.runs_this_month == 1
    # Most recent row overall, by UTC time.
    assert november.last_run_usd == pytest.approx(1.00)
    assert state.spend_rows()[0]["at"] == "2026-11-01T07:30:00+00:00"


def test_spend_day_one_projection_and_naive_now(state):
    spend(state, "2026-12-01T06:00:00Z", 0.25)
    summary = state.spend_summary(datetime(2026, 12, 1, 6, 1), 10.0)
    assert summary.month == "2026-12"
    assert summary.projected_month_usd == pytest.approx(0.25 * 31)


def test_empty_month_after_spend_keeps_last_run(state):
    spend(state, "2026-10-31T06:00:00+00:00", 0.70)
    summary = state.spend_summary(datetime(2026, 11, 1, 5, 0, tzinfo=UTC), 10.0)
    assert summary.month_to_date_usd == 0.0
    assert summary.runs_this_month == 0
    assert summary.projected_month_usd == 0.0
    assert summary.last_run_usd == pytest.approx(0.70)


def test_project_month_guards():
    assert project_month(0.0, datetime(2026, 11, 1, tzinfo=UTC)) == 0.0
    assert project_month(3.0, datetime(2026, 2, 28, tzinfo=UTC)) == pytest.approx(3.0)
    assert project_month(1.0, datetime(2028, 2, 1, tzinfo=UTC)) == pytest.approx(29.0)


def test_spend_rows_newest_first_with_cli_keys(state):
    spend(state, "2026-11-01T06:00:00+00:00", 0.30)
    spend(state, "2026-11-02T06:00:00+00:00", 0.40)
    rows = state.spend_rows(limit=1)
    assert len(rows) == 1
    assert rows[0]["cost_usd"] == pytest.approx(0.40)
    assert set(rows[0]) == {
        "at",
        "kind",
        "model",
        "cost_usd",
        "input_tokens",
        "output_tokens",
        "turns",
    }
