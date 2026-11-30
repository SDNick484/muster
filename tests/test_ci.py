from __future__ import annotations

from datetime import UTC, datetime, timedelta

from muster.collectors import Context, ci
from muster.config import Config
from muster.gh import GHError
from muster.models import Repo
from muster.testing import FakeGH

NOW = datetime(2026, 3, 10, 6, 0, tzinfo=UTC)
CI_WF = {
    "id": 11,
    "name": "CI",
    "path": ".github/workflows/ci.yml",
    "state": "active",
    "html_url": "https://github.com/octo/widget/blob/main/.github/workflows/ci.yml",
}


def stamp(days_ago: float) -> str:
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(
    run_id: int,
    days_ago: float,
    conclusion: str | None = "success",
    *,
    workflow_id: int = 11,
    sha: str | None = None,
    attempt: int = 1,
    event: str = "push",
    status: str = "completed",
) -> dict:
    return {
        "id": run_id,
        "workflow_id": workflow_id,
        "run_number": run_id,
        "run_attempt": attempt,
        "status": status,
        "conclusion": conclusion,
        "event": event,
        "head_branch": "main",
        "head_sha": sha or f"{run_id:040x}",
        "created_at": stamp(days_ago),
        "run_started_at": stamp(days_ago),
        "html_url": f"https://github.com/octo/widget/actions/runs/{run_id}",
    }


def routes(repo: str, workflows: list[dict], runs: list[dict]) -> dict:
    return {
        f"repos/octo/{repo}/actions/workflows": {
            "total_count": len(workflows),
            "workflows": workflows,
        },
        f"repos/octo/{repo}/actions/runs": {"total_count": len(runs), "workflow_runs": runs},
    }


def make_ctx(gh: FakeGH, *names: str, thresholds: dict | None = None) -> Context:
    config = Config(owner="octo", thresholds=thresholds or {})
    return Context(gh=gh, config=config, repos=[Repo(name=n) for n in names], now=NOW)


def test_green_workflow_yields_nothing():
    gh = FakeGH(routes=routes("widget", [CI_WF], [run(3, 1), run(2, 2), run(1, 3)]))
    ctx = make_ctx(gh, "widget")
    assert ci.collect(ctx) == []
    assert ctx.errors == []
    assert len(gh.calls) == 2


def test_red_workflow_reports_since_first_failure_after_last_success():
    runs = [
        run(6, 0.5, None, status="in_progress"),
        run(5, 1, "cancelled"),
        run(4, 2, "failure"),
        run(3, 5, "failure"),
        run(2, 9, "success"),
        run(1, 12, "failure"),
    ]
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], runs)), "widget")
    (finding,) = ci.collect(ctx)
    assert finding.id == "ci:widget:red:ci.yml"
    assert finding.severity == "high"
    assert finding.evidence["run_id"] == 4
    assert finding.evidence["failing_streak"] == 2
    assert finding.evidence["red_days"] == 5
    assert finding.evidence["red_since_is_lower_bound"] is False
    assert finding.evidence["last_success_at"] == stamp(9)
    assert finding.url.endswith("/actions/runs/4")
    assert "2 failing in a row" in finding.detail


def test_red_with_no_success_in_a_full_window_is_a_lower_bound():
    runs = [run(i, 3 - i, "failure") for i in (3, 2, 1)]
    ctx = make_ctx(
        FakeGH(routes=routes("widget", [CI_WF], runs)),
        "widget",
        thresholds={"ci_runs_window": 3},
    )
    (finding,) = ci.collect(ctx)
    assert finding.evidence["red_since_is_lower_bound"] is True
    assert "at least" in finding.detail


def test_red_that_never_passed():
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], [run(1, 4, "timed_out")])), "widget")
    (finding,) = ci.collect(ctx)
    assert finding.key == "red:ci.yml"
    assert "never passed" in finding.detail


def test_cancelled_and_pull_request_runs_do_not_decide():
    runs = [
        run(4, 1, "failure", event="pull_request"),
        run(3, 2, "cancelled"),
        run(2, 3, "skipped"),
        run(1, 4, "success"),
    ]
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], runs)), "widget")
    assert ci.collect(ctx) == []


def test_key_is_stable_when_volatile_data_changes():
    first = [run(2, 1, "failure", sha="a" * 40), run(1, 3, "success")]
    second = [
        run(9, 0.2, "failure", sha="b" * 40),
        run(8, 0.5, "failure", sha="c" * 40),
        run(2, 2, "failure", sha="a" * 40),
        run(1, 4, "success"),
    ]
    one = ci.collect(make_ctx(FakeGH(routes=routes("widget", [CI_WF], first)), "widget"))
    two = ci.collect(make_ctx(FakeGH(routes=routes("widget", [CI_WF], second)), "widget"))
    assert [f.id for f in one] == [f.id for f in two] == ["ci:widget:red:ci.yml"]
    assert one[0].evidence["run_id"] != two[0].evidence["run_id"]
    assert one[0].evidence["failing_streak"] != two[0].evidence["failing_streak"]


def test_flaky_passed_on_rerun():
    runs = [run(3, 1), run(2, 2, attempt=2), run(1, 3)]
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], runs)), "widget")
    (finding,) = ci.collect(ctx)
    assert finding.id == "ci:widget:flaky:ci.yml"
    assert finding.severity == "low"
    assert finding.evidence["passed_on_rerun"][0]["run_id"] == 2
    assert finding.evidence["events"] == 1


def test_flaky_mixed_results_on_one_commit_names_the_events():
    sha = "d" * 40
    runs = [
        run(3, 1),
        run(2, 2, "failure", sha=sha, event="schedule"),
        run(1, 3, "success", sha=sha),
    ]
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], runs)), "widget")
    (finding,) = ci.collect(ctx)
    assert finding.key == "flaky:ci.yml"
    assert finding.evidence["mixed_result_commits"] == [
        {"sha": sha[:12], "failed_on": ["schedule"], "passed_on": ["push"]}
    ]
    assert "failed (on schedule)" in finding.detail


def test_flaky_outside_window_is_ignored_and_many_events_are_medium():
    old = [run(3, 1), run(2, 20, attempt=3), run(1, 30)]
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], old)), "widget")
    assert ci.collect(ctx) == []

    many = [run(10, 0.5)] + [run(i, i, attempt=2) for i in range(1, 5)]
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], many)), "widget")
    (finding,) = ci.collect(ctx)
    assert finding.severity == "medium"


def test_flaky_finding_stays_while_the_workflow_is_red():
    # It used to vanish (resolve) the night the workflow went red and come
    # back as new once green, with the same evidence still in the window.
    green = [run(2, 2, attempt=2), run(1, 3)]
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], green)), "widget")
    assert [f.key for f in ci.collect(ctx)] == ["flaky:ci.yml"]

    red = [run(3, 1, "failure"), *green]
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], red)), "widget")
    by_key = {f.key: f for f in ci.collect(ctx)}
    assert set(by_key) == {"red:ci.yml", "flaky:ci.yml"}
    assert by_key["red:ci.yml"].evidence["flaky"]["events"] == 1
    flaky = by_key["flaky:ci.yml"]
    assert flaky.evidence["events"] == 1
    assert "green now" not in flaky.detail
    assert "failing now" in flaky.detail

    # Once the evidence leaves the window, only red is left.
    old = [run(3, 1, "failure"), run(2, 20, attempt=2), run(1, 30)]
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], old)), "widget")
    assert [f.key for f in ci.collect(ctx)] == ["red:ci.yml"]


def test_disabled_for_inactivity_and_manually_disabled():
    nightly = {
        "id": 12,
        "name": "Nightly",
        "path": ".github/workflows/nightly.yml",
        "state": "disabled_inactivity",
        "html_url": "https://github.com/octo/widget/actions/workflows/nightly.yml",
    }
    manual = {
        "id": 13,
        "name": "Old",
        "path": ".github/workflows/old.yml",
        "state": "disabled_manually",
    }
    runs = [run(2, 70, "failure", workflow_id=12), run(1, 80, "failure", workflow_id=13)]
    gh = FakeGH(routes=routes("widget", [nightly, manual], runs))
    ctx = make_ctx(gh, "widget")
    (finding,) = ci.collect(ctx)
    assert finding.id == "ci:widget:disabled:nightly.yml"
    assert finding.severity == "low"
    # Nothing is active, so the runs are never fetched.
    assert len(gh.calls) == 1


def test_quiet_workflow_outside_a_full_window_gets_its_own_lookup():
    release = {"id": 14, "name": "Release", "path": ".github/workflows/release.yml",
               "state": "active"}
    table = routes("widget", [CI_WF, release], [run(3, 1), run(2, 2)])
    table["repos/octo/widget/actions/workflows/14/runs"] = {
        "total_count": 1,
        "workflow_runs": [run(1, 40, "failure", workflow_id=14)],
    }
    gh = FakeGH(routes=table)
    ctx = make_ctx(gh, "widget", thresholds={"ci_runs_window": 2})
    (finding,) = ci.collect(ctx)
    assert finding.id == "ci:widget:red:release.yml"
    assert "never passed" in finding.detail
    assert len(gh.calls) == 3


def test_not_available_is_neither_a_finding_nor_an_error():
    table = {
        # widget: Actions API answers 404 (FakeGH default for unknown paths).
        "repos/octo/gizmo/actions/workflows": {"total_count": 0, "workflows": []},
        "repos/octo/doodad/actions/workflows": {"total_count": 1, "workflows": [CI_WF]},
        "repos/octo/doodad/actions/runs": {"total_count": 0, "workflow_runs": []},
    }
    ctx = make_ctx(FakeGH(routes=table), "widget", "gizmo", "doodad")
    assert ci.collect(ctx) == []
    assert ctx.errors == []


FORBIDDEN = (
    "gh: Resource not accessible by personal access token (HTTP 403)",
    "gh: API rate limit exceeded for user ID 1. (HTTP 403)",
    "gh: You have triggered an abuse detection mechanism. Please wait. (HTTP 403)",
    "gh: Forbidden (HTTP 403)",
)


def test_every_403_on_the_workflow_list_is_an_error_for_the_whole_repo():
    # "Not accessible" used to count as "no Actions here", emit nothing, and
    # let the next diff resolve every red finding.
    for message in FORBIDDEN:
        table = {"repos/octo/widget/actions/workflows": GHError(message, 403)}
        ctx = make_ctx(FakeGH(routes=table), "widget")
        assert ci.collect(ctx) == []
        assert [(e.collector, e.repo, e.check) for e in ctx.errors] == [("ci", "widget", None)]
        assert "403" in ctx.errors[0].message


def test_unreadable_runs_leave_red_and_flaky_unread_but_keep_disabled():
    nightly = {
        "id": 12,
        "name": "Nightly",
        "path": ".github/workflows/nightly.yml",
        "state": "disabled_inactivity",
    }
    for error in (*(GHError(m, 403) for m in FORBIDDEN), GHError("gh: Bad Gateway (HTTP 502)", 502)):
        table = routes("widget", [CI_WF, nightly], [])
        table["repos/octo/widget/actions/runs"] = error
        ctx = make_ctx(FakeGH(routes=table), "widget")
        assert [f.key for f in ci.collect(ctx)] == ["disabled:nightly.yml"]
        assert sorted((e.repo, e.check) for e in ctx.errors) == [
            ("widget", "flaky"),
            ("widget", "red"),
        ]


def _quiet_fleet(count):
    """One busy green workflow that fills the window, and `count` quiet red ones."""
    quiet = [
        {"id": 20 + n, "name": f"Q{n}", "path": f".github/workflows/q{n}.yml", "state": "active"}
        for n in range(count)
    ]
    table = routes("widget", [CI_WF, *quiet], [run(3, 1), run(2, 2)])
    for n in range(count):
        table[f"repos/octo/widget/actions/workflows/{20 + n}/runs"] = {
            "total_count": 1,
            "workflow_runs": [run(100 + n, 40, "failure", workflow_id=20 + n)],
        }
    return table


def test_every_quiet_workflow_outside_a_full_window_is_looked_up():
    # Four used to be the cap; the fifth and sixth silently lost their red.
    ctx = make_ctx(FakeGH(routes=_quiet_fleet(6)), "widget", thresholds={"ci_runs_window": 2})
    assert sorted(f.key for f in ci.collect(ctx)) == [f"red:q{n}.yml" for n in range(6)]
    assert ctx.errors == []


def test_workflows_past_the_lookup_cap_are_unread_not_dropped():
    gh = FakeGH(routes=_quiet_fleet(4))
    ctx = make_ctx(gh, "widget", thresholds={"ci_runs_window": 2, "ci_max_extra_workflows": 2})
    assert sorted(f.key for f in ci.collect(ctx)) == ["red:q0.yml", "red:q1.yml"]
    assert len(gh.calls) == 4
    assert sorted(e.check for e in ctx.errors) == [
        "flaky:q2.yml",
        "flaky:q3.yml",
        "red:q2.yml",
        "red:q3.yml",
    ]
    assert all(e.repo == "widget" for e in ctx.errors)


def test_a_failed_lookup_of_one_quiet_workflow_is_unread_for_that_workflow_only():
    table = _quiet_fleet(3)
    table["repos/octo/widget/actions/workflows/21/runs"] = GHError(FORBIDDEN[1], 403)
    del table["repos/octo/widget/actions/workflows/22/runs"]  # 404: deleted meanwhile
    ctx = make_ctx(FakeGH(routes=table), "widget", thresholds={"ci_runs_window": 2})
    assert [f.key for f in ci.collect(ctx)] == ["red:q0.yml"]
    assert sorted(e.check for e in ctx.errors) == ["flaky:q1.yml", "red:q1.yml"]


def test_workflow_with_only_undecided_runs_in_a_full_window_gets_a_lookup():
    # A red workflow whose newest run is still going must not look clean just
    # because its last verdict fell out of the window.
    release = {"id": 14, "name": "Release", "path": ".github/workflows/release.yml",
               "state": "active"}
    window = [run(9, 0, None, workflow_id=14, status="in_progress"), run(3, 1)]
    table = routes("widget", [CI_WF, release], window)
    table["repos/octo/widget/actions/workflows/14/runs"] = {
        "total_count": 2,
        "workflow_runs": [window[0], run(1, 40, "failure", workflow_id=14)],
    }
    ctx = make_ctx(FakeGH(routes=table), "widget", thresholds={"ci_runs_window": 2})
    (finding,) = ci.collect(ctx)
    assert finding.key == "red:release.yml"
    assert finding.evidence["run_id"] == 1


def test_errors_still_land_on_a_context_without_the_check_argument():
    class OldContext(Context):
        def error(self, collector, repo, message):  # the signature before `check`
            super().error(collector, repo, message)

    table = routes("widget", [CI_WF], [])
    table["repos/octo/widget/actions/runs"] = GHError(FORBIDDEN[0], 403)
    ctx = OldContext(
        gh=FakeGH(routes=table), config=Config(owner="octo"), repos=[Repo(name="widget")], now=NOW
    )
    assert ci.collect(ctx) == []
    assert {(e.collector, e.repo) for e in ctx.errors} == {("ci", "widget")}


def test_one_failing_repo_does_not_lose_the_other():
    table = routes("gadget", [CI_WF], [run(1, 1, "failure")])
    table["repos/octo/widget/actions/workflows"] = GHError("Server Error", 500)
    ctx = make_ctx(FakeGH(routes=table), "widget", "gadget")
    findings = ci.collect(ctx)
    assert [f.id for f in findings] == ["ci:gadget:red:ci.yml"]
    (error,) = ctx.errors
    assert (error.collector, error.repo) == ("ci", "widget")
    assert "500" in error.message


def test_rate_limit_403_is_an_error_not_unavailable():
    table = {
        "repos/octo/widget/actions/workflows": GHError("API rate limit exceeded for user", 403)
    }
    ctx = make_ctx(FakeGH(routes=table), "widget")
    assert ci.collect(ctx) == []
    assert len(ctx.errors) == 1


def test_null_fields_do_not_crash():
    wf = {"id": 15, "name": None, "path": ".github/workflows/x.yml", "state": "active"}
    runs = [
        {"id": 1, "workflow_id": 15, "status": "completed", "conclusion": "failure",
         "head_sha": None, "run_attempt": None, "created_at": None, "run_started_at": None,
         "event": None, "html_url": None},
    ]
    ctx = make_ctx(FakeGH(routes=routes("widget", [wf], runs)), "widget")
    (finding,) = ci.collect(ctx)
    assert finding.key == "red:x.yml"
    assert ctx.errors == []


def test_flaky_evidence_names_the_most_recent_failing_run_of_each_event():
    sha, other = "d" * 40, "f" * 40
    runs = [
        run(9, 0.5),
        run(8, 1, "success", sha=other),
        run(7, 2, "timed_out", sha=other, event="workflow_dispatch"),
        run(6, 3, attempt=3),
        run(5, 4, "success", sha=sha),
        run(4, 5, "failure", sha=sha, event="schedule"),
        run(3, 6, "failure", sha=sha, event="schedule"),
        run(2, 7, "cancelled", sha=sha),
    ]
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], runs)), "widget")
    (finding,) = ci.collect(ctx)
    assert finding.key == "flaky:ci.yml"
    assert finding.evidence["events"] == 3
    assert finding.evidence["failing_runs"] == [
        {
            "run_id": 7,
            "html_url": "https://github.com/octo/widget/actions/runs/7",
            "event": "workflow_dispatch",
            "created_at": stamp(2),
            "kind": "mixed_result",
        },
        {
            "run_id": 6,
            "html_url": "https://github.com/octo/widget/actions/runs/6",
            "event": "push",
            "created_at": stamp(3),
            "kind": "passed_on_rerun",
        },
        {
            "run_id": 4,
            "html_url": "https://github.com/octo/widget/actions/runs/4",
            "event": "schedule",
            "created_at": stamp(5),
            "kind": "mixed_result",
        },
    ]


def test_flaky_failing_runs_are_capped_and_the_key_does_not_move():
    runs = [run(50, 0.1)]
    for i in range(1, 9):
        sha = f"{i:040x}"
        runs += [run(2 * i + 1, i, "success", sha=sha), run(2 * i, i + 0.1, "failure", sha=sha)]
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], runs)), "widget")
    (finding,) = ci.collect(ctx)
    assert finding.id == "ci:widget:flaky:ci.yml"
    assert finding.evidence["events"] == 8
    listed = finding.evidence["failing_runs"]
    assert len(listed) == ci.FLAKY_RUNS_CAP < 8
    assert [r["run_id"] for r in listed] == [2, 4, 6, 8, 10][: ci.FLAKY_RUNS_CAP]


def test_red_evidence_run_id_is_the_failing_run_not_a_newer_undecided_one():
    sha = "e" * 40
    runs = [
        run(6, 0.1, None, status="in_progress"),
        run(5, 0.5, "cancelled"),
        run(4, 1, "failure"),
        run(3, 2, "failure", sha=sha),
        run(2, 3, "success", sha=sha),
    ]
    ctx = make_ctx(FakeGH(routes=routes("widget", [CI_WF], runs)), "widget")
    finding, flaky = sorted(ci.collect(ctx), key=lambda f: f.key, reverse=True)
    assert (finding.key, flaky.key) == ("red:ci.yml", "flaky:ci.yml")
    assert finding.evidence["run_id"] == 4
    assert finding.evidence["html_url"] == "https://github.com/octo/widget/actions/runs/4"
    assert finding.evidence["conclusion"] == "failure"
    assert finding.url == "https://github.com/octo/widget/actions/runs/4"
    assert [r["run_id"] for r in finding.evidence["flaky"]["failing_runs"]] == [3]
