from __future__ import annotations

from datetime import UTC, datetime, timedelta

from muster.collectors import Context, backlog
from muster.config import Config
from muster.gh import GHError
from muster.models import Repo
from muster.testing import FakeGH

NOW = datetime(2026, 3, 10, 6, 0, tzinfo=UTC)


def stamp(days_ago: float) -> str:
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def pr(
    number: int,
    days_ago: float,
    *,
    repo: str = "widget",
    login: str = "octo",
    draft: bool = False,
    reviewers: list | None = None,
    sha: str | None = None,
    title: str | None = None,
) -> dict:
    return {
        "number": number,
        "title": title or f"Change {number}",
        "user": {"login": login},
        "draft": draft,
        "created_at": stamp(days_ago),
        "updated_at": stamp(days_ago),
        "requested_reviewers": reviewers or [],
        "requested_teams": [],
        "head": {"sha": sha or f"{number:040x}"},
        "html_url": f"https://github.com/octo/{repo}/pull/{number}",
    }


def bot_pr(number: int, days_ago: float) -> dict:
    return pr(number, days_ago, login="dependabot[bot]", title=f"Bump thing to {number}")


def checks(*conclusions: str | None, days_ago: float = 1) -> dict:
    runs = [
        {
            "name": f"job-{i}",
            "status": "completed" if c else "in_progress",
            "conclusion": c,
            "completed_at": stamp(days_ago) if c else None,
        }
        for i, c in enumerate(conclusions)
    ]
    return {"total_count": len(runs), "check_runs": runs}


def issue(number: int, title: str, days_ago: float = 1, *, is_pr: bool = False) -> dict:
    data = {"number": number, "title": title, "created_at": stamp(days_ago)}
    if is_pr:
        data["pull_request"] = {"url": "x"}
    return data


def routes(
    repo: str,
    pulls: list[dict] | None = None,
    issues: list[dict] | None = None,
    check_runs: dict[int, dict] | None = None,
    reviews: dict[int, list] | None = None,
) -> dict:
    pulls = pulls or []
    table: dict = {
        f"repos/octo/{repo}/pulls": pulls,
        f"repos/octo/{repo}/issues": issues or [],
    }
    by_number = {p["number"]: p for p in pulls}
    for number, value in (check_runs or {}).items():
        table[f"repos/octo/{repo}/commits/{by_number[number]['head']['sha']}/check-runs"] = value
    for number, value in (reviews or {}).items():
        table[f"repos/octo/{repo}/pulls/{number}/reviews"] = value
    return table


def make_ctx(gh: FakeGH, *names: str, thresholds: dict | None = None) -> Context:
    config = Config(owner="octo", thresholds=thresholds or {})
    return Context(gh=gh, config=config, repos=[Repo(name=n) for n in names], now=NOW)


def collect(table: dict, *names: str, thresholds: dict | None = None):
    gh = FakeGH(routes=table)
    ctx = make_ctx(gh, *(names or ("widget",)), thresholds=thresholds)
    return backlog.collect(ctx), ctx, gh


def test_empty_repo_costs_two_calls_and_finds_nothing():
    findings, ctx, gh = collect(routes("widget"))
    assert findings == []
    assert ctx.errors == []
    assert len(gh.calls) == 2


def test_green_pr_is_ready_low_then_medium_after_a_week():
    table = routes(
        "widget",
        pulls=[pr(7, 3), pr(8, 20)],
        check_runs={7: checks("success", "skipped", days_ago=2), 8: checks("success", days_ago=9)},
        reviews={7: [], 8: [{"user": {"login": "sam"}, "state": "COMMENTED", "submitted_at": "x"}]},
    )
    findings, ctx, _ = collect(table)
    by_id = {f.id: f for f in findings}
    assert set(by_id) == {"backlog:widget:pr-7", "backlog:widget:pr-8"}
    assert all(f.evidence["state"] == "ready" for f in findings)
    assert by_id["backlog:widget:pr-7"].severity == "low"
    assert by_id["backlog:widget:pr-7"].evidence["waiting_days"] == 2
    assert by_id["backlog:widget:pr-8"].severity == "medium"
    assert by_id["backlog:widget:pr-8"].url == "https://github.com/octo/widget/pull/8"
    assert ctx.errors == []


def test_not_ready_when_failing_pending_no_checks_or_changes_requested():
    table = routes(
        "widget",
        pulls=[pr(1, 2), pr(2, 2), pr(3, 2), pr(4, 2)],
        check_runs={
            1: checks("success", "failure"),
            2: checks("success", None),
            3: {"total_count": 0, "check_runs": []},
            4: checks("success"),
        },
        reviews={
            4: [
                {"user": {"login": "sam"}, "state": "APPROVED", "submitted_at": stamp(3)},
                {"user": {"login": "sam"}, "state": "CHANGES_REQUESTED", "submitted_at": stamp(1)},
            ]
        },
    )
    findings, ctx, _ = collect(table)
    assert findings == []
    assert ctx.errors == []


def test_draft_and_review_requested_prs_are_not_checked():
    table = routes(
        "widget", pulls=[pr(1, 2, draft=True), pr(2, 2, reviewers=[{"login": "sam"}])]
    )
    findings, _, gh = collect(table)
    assert findings == []
    assert len(gh.calls) == 2


def test_stale_pr_low_with_reason():
    table = routes(
        "widget",
        pulls=[pr(1, 45), pr(2, 60, draft=True), pr(3, 10)],
        check_runs={1: checks("failure"), 3: checks("failure")},
    )
    findings, _, _ = collect(table)
    by_key = {f.key: f for f in findings}
    assert set(by_key) == {"pr-1", "pr-2"}
    assert all(f.severity == "low" and f.evidence["state"] == "stale" for f in findings)
    assert by_key["pr-1"].evidence["age_days"] == 45
    assert "checks are failing" in by_key["pr-1"].detail
    assert "draft" in by_key["pr-2"].detail


def test_ready_wins_over_stale():
    table = routes("widget", pulls=[pr(1, 90)], check_runs={1: checks("success")}, reviews={1: []})
    findings, _, _ = collect(table)
    assert [(f.key, f.evidence["state"]) for f in findings] == [("pr-1", "ready")]
    assert findings[0].severity == "low"  # green for one day, however old the PR


def test_one_key_per_pr_whether_it_is_ready_or_stale():
    # A PR whose checks flip used to trade `ready:pr-1` for `stale:pr-1`:
    # one resolved and one new for the same pull request.
    def night(*conclusions):
        table = routes(
            "widget", pulls=[pr(1, 90)], check_runs={1: checks(*conclusions)}, reviews={1: []}
        )
        (finding,) = collect(table)[0]
        return finding

    green, failing = night("success"), night("success", "failure")
    assert green.id == failing.id == "backlog:widget:pr-1"
    assert (green.evidence["state"], failing.evidence["state"]) == ("ready", "stale")
    assert green.title != failing.title
    assert "waiting for a merge" in green.title
    assert "open for more than 30 days" in failing.title


def test_prs_past_the_inspection_cap_are_said_to_be_uninspected_not_dropped():
    # #1 and #2 are inspected. #3 is old enough to be a finding by age alone.
    # #4 and #5 are young: whether they are ready is not known, and saying
    # nothing would resolve a `ready` finding from the night before.
    pulls = [pr(1, 50), pr(2, 50), pr(3, 40), pr(4, 2), pr(5, 2)]
    table = routes(
        "widget",
        pulls=pulls,
        check_runs={n: checks("success") for n in range(1, 6)},
        reviews={n: [] for n in range(1, 6)},
    )
    findings, ctx, gh = collect(table, thresholds={"backlog_max_prs_checked": 2})
    assert len([c for c in gh.calls if "/check-runs" in c[1]]) == 2
    by_key = {f.key: f for f in findings}
    assert {k: f.evidence["state"] for k, f in by_key.items()} == {
        "pr-1": "ready",
        "pr-2": "ready",
        "pr-3": "stale",
    }
    assert by_key["pr-3"].evidence["checks"] == {"state": "not_inspected", "total": 0}
    assert "not looked at" in by_key["pr-3"].detail
    assert sorted((e.repo, e.check) for e in ctx.errors) == [("widget", "pr-4"), ("widget", "pr-5")]

    # With room for all of them nothing is unread.
    findings, ctx, _ = collect(table)
    assert {f.key for f in findings} == {"pr-1", "pr-2", "pr-3", "pr-4", "pr-5"}
    assert ctx.errors == []


def test_drafts_and_review_requested_prs_do_not_use_up_the_cap_or_count_as_uninspected():
    pulls = [pr(1, 2, draft=True), pr(2, 2, reviewers=[{"login": "sam"}]), pr(3, 2)]
    table = routes("widget", pulls=pulls, check_runs={3: checks("success")}, reviews={3: []})
    findings, ctx, _ = collect(table, thresholds={"backlog_max_prs_checked": 1})
    assert [f.key for f in findings] == ["pr-3"]
    assert ctx.errors == []


def test_dependabot_prs_roll_up_into_one_finding():
    table = routes("widget", pulls=[bot_pr(1, 4), bot_pr(2, 10)])
    findings, _, gh = collect(table)
    (finding,) = findings
    assert finding.id == "backlog:widget:dependabot-prs"
    assert finding.severity == "low"
    assert finding.evidence["count"] == 2
    assert finding.evidence["oldest_days"] == 10
    assert len(gh.calls) == 2  # no per-PR calls for bot PRs


def test_dependabot_rollup_medium_by_count_or_age_and_quiet_when_fresh():
    many, _, _ = collect(routes("widget", pulls=[bot_pr(n, 3) for n in range(1, 6)]))
    assert many[0].severity == "medium"
    old, _, _ = collect(routes("widget", pulls=[bot_pr(1, 40)]))
    assert old[0].severity == "medium"
    fresh, _, _ = collect(routes("widget", pulls=[bot_pr(1, 0.5)]))
    assert fresh == []


def test_prompt_issues_counted_without_pull_requests():
    table = routes(
        "widget",
        issues=[
            issue(1, "Prompt: add the thing", 12),
            issue(2, "prompt: lower case counts", 3),
            issue(3, "Bug: not a prompt"),
            issue(4, "Prompt: this one is a PR", is_pr=True),
            issue(5, None),
        ],
    )
    findings, _, _ = collect(table)
    (finding,) = findings
    assert finding.id == "backlog:widget:prompt-issues"
    assert finding.severity == "info"
    assert finding.evidence["count"] == 2
    assert finding.evidence["oldest_days"] == 12
    assert [i["number"] for i in finding.evidence["issues"]] == [1, 2]


def test_keys_are_stable_when_volatile_data_changes():
    first = routes(
        "widget",
        pulls=[pr(7, 2, sha="a" * 40), pr(9, 40, draft=True), bot_pr(20, 3)],
        issues=[issue(1, "Prompt: one")],
        check_runs={7: checks("success", days_ago=1)},
        reviews={7: []},
    )
    second = routes(
        "widget",
        pulls=[pr(7, 12, sha="b" * 40), pr(9, 50, draft=True), bot_pr(20, 13), bot_pr(21, 5)],
        issues=[issue(1, "Prompt: one", 11), issue(2, "Prompt: two")],
        check_runs={7: checks("success", "success", days_ago=10)},
        reviews={7: []},
    )
    one, _, _ = collect(first)
    two, _, _ = collect(second)
    assert sorted(f.id for f in one) == sorted(f.id for f in two)
    assert {f.key for f in one} == {"pr-7", "pr-9", "dependabot-prs", "prompt-issues"}
    ready = [next(f for f in fs if f.key == "pr-7") for fs in (one, two)]
    assert [f.severity for f in ready] == ["low", "medium"]


FORBIDDEN = (
    "gh: Resource not accessible by personal access token (HTTP 403)",
    "gh: API rate limit exceeded for user ID 1. (HTTP 403)",
    "gh: You have triggered an abuse detection mechanism. Please wait. (HTTP 403)",
    "gh: Forbidden (HTTP 403)",
)


def test_one_failing_repo_does_not_lose_the_other():
    table = routes("gadget", issues=[issue(1, "Prompt: one")])
    table["repos/octo/widget/pulls"] = GHError("Server Error", 500)
    table["repos/octo/widget/issues"] = [issue(2, "Prompt: two")]
    findings, ctx, _ = collect(table, "widget", "gadget")
    # The issues of the failing repo were still read.
    assert sorted(f.id for f in findings) == [
        "backlog:gadget:prompt-issues",
        "backlog:widget:prompt-issues",
    ]
    assert sorted((e.collector, e.repo, e.check) for e in ctx.errors) == [
        ("backlog", "widget", "dependabot-prs"),
        ("backlog", "widget", "pr"),
    ]
    assert all("500" in e.message for e in ctx.errors)


def test_not_available_parts_are_skipped_without_error():
    table = {
        # widget: nothing routed, so pulls and issues both answer 404.
        "repos/octo/gadget/pulls": [bot_pr(1, 5)],
        "repos/octo/gadget/issues": GHError("Issues are disabled for this repo", 410),
    }
    findings, ctx, _ = collect(table, "widget", "gadget")
    assert sorted(f.id for f in findings) == ["backlog:gadget:dependabot-prs"]
    assert ctx.errors == []


def test_every_403_on_pulls_is_unread_never_an_empty_backlog():
    # "Resource not accessible" used to read as "no pull requests", and the
    # next diff resolved every PR finding.
    for message in FORBIDDEN:
        table = routes("widget", issues=[issue(1, "Prompt: one")])
        table["repos/octo/widget/pulls"] = GHError(message, 403)
        findings, ctx, _ = collect(table)
        assert [f.key for f in findings] == ["prompt-issues"]
        assert sorted(e.check for e in ctx.errors) == ["dependabot-prs", "pr"]


def test_every_403_on_issues_is_unread_for_the_prompt_count_only():
    for message in FORBIDDEN:
        table = routes("widget", pulls=[bot_pr(1, 5)])
        table["repos/octo/widget/issues"] = GHError(message, 403)
        findings, ctx, _ = collect(table)
        assert [f.key for f in findings] == ["dependabot-prs"]
        assert [(e.repo, e.check) for e in ctx.errors] == [("widget", "prompt-issues")]


def test_unreadable_checks_are_an_error_for_that_pr_not_a_quiet_unknown():
    # A young PR that was `ready` last night: no finding, but held as unread.
    for error in (None, *(GHError(m, 403) for m in FORBIDDEN), GHError("gh timed out")):
        table = routes("widget", pulls=[pr(1, 2), pr(2, 2)], check_runs={2: checks("success")},
                       reviews={2: []})
        if error is not None:  # None: no route, the fake answers 404
            table[f"repos/octo/widget/commits/{1:040x}/check-runs"] = error
        findings, ctx, _ = collect(table)
        assert [f.key for f in findings] == ["pr-2"]
        assert [(e.repo, e.check) for e in ctx.errors] == [("widget", "pr-1")]

    # An old one is still a finding by age alone, and says what is not known.
    table = routes("widget", pulls=[pr(1, 45)])
    table[f"repos/octo/widget/commits/{1:040x}/check-runs"] = GHError(FORBIDDEN[1], 403)
    (finding,), ctx, _ = collect(table)
    assert (finding.key, finding.evidence["state"]) == ("pr-1", "stale")
    assert finding.evidence["checks"]["state"] == "unknown"
    assert "could not be read" in finding.detail
    assert [e.check for e in ctx.errors] == ["pr-1"]


def test_unreadable_reviews_do_not_make_a_green_pr_ready():
    table = routes("widget", pulls=[pr(1, 2)], check_runs={1: checks("success")})
    table["repos/octo/widget/pulls/1/reviews"] = GHError(FORBIDDEN[0], 403)
    findings, ctx, _ = collect(table)
    assert findings == []
    assert [(e.repo, e.check) for e in ctx.errors] == [("widget", "pr-1")]


def test_errors_still_land_on_a_context_without_the_check_argument():
    class OldContext(Context):
        def error(self, collector, repo, message):  # the signature before `check`
            super().error(collector, repo, message)

    table = routes("widget")
    table["repos/octo/widget/issues"] = GHError(FORBIDDEN[1], 403)
    ctx = OldContext(
        gh=FakeGH(routes=table), config=Config(owner="octo"), repos=[Repo(name="widget")], now=NOW
    )
    assert backlog.collect(ctx) == []
    assert [(e.collector, e.repo) for e in ctx.errors] == [("backlog", "widget")]


def test_null_fields_do_not_crash():
    odd = {"number": 3, "title": None, "user": None, "draft": None, "created_at": None,
           "head": None, "requested_reviewers": None}
    findings, ctx, _ = collect(routes("widget", pulls=[odd, {"number": None}]))
    assert findings == []
    assert ctx.errors == []
