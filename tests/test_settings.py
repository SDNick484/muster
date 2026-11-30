from __future__ import annotations

import json
from datetime import UTC, datetime

from muster.collectors import Context, settings
from muster.config import Config
from muster.gh import GHError
from muster.models import Repo
from muster.testing import FakeGH

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
RECENT = "2026-05-25T08:00:00Z"
OLD = "2026-01-10T08:00:00Z"

ENABLED = {
    "secret_scanning": {"status": "enabled"},
    "secret_scanning_push_protection": {"status": "enabled"},
}
PROTECTION = {
    "required_status_checks": {"strict": True, "contexts": ["test"], "checks": []},
    "enforce_admins": {"enabled": False},
}


def repo_json(name="widget", **overrides):
    data = {
        "name": name,
        "private": False,
        "visibility": "public",
        "default_branch": "main",
        "pushed_at": RECENT,
        "license": {"key": "mit", "spdx_id": "MIT"},
        "security_and_analysis": ENABLED,
    }
    data.update(overrides)
    return data


def healthy_routes(name="widget", **overrides):
    """A repo with everything switched on: no findings."""
    base = f"repos/octo/{name}"
    return {
        base: repo_json(name, **overrides),
        f"{base}/branches/main/protection": PROTECTION,
        f"{base}/rules/branches/main": [],
        f"{base}/secret-scanning/alerts": [],
    }


def run(routes, files=None, repos=("widget",), thresholds=None):
    gh = FakeGH(owner="octo", routes=routes, files=files)
    config = Config(owner="octo", workers=2, thresholds=thresholds or {})
    ctx = Context(gh=gh, config=config, repos=[Repo(name=n) for n in repos], now=NOW)
    return settings.collect(ctx), ctx


def by_key(findings):
    return {f.key: f for f in findings}


def test_name_matches_registry():
    assert settings.NAME == "settings"


def test_healthy_repo_has_no_findings():
    findings, ctx = run(healthy_routes())
    assert findings == []
    assert ctx.errors == []
    assert len(ctx.gh.calls) <= 6


# -- branch protection -------------------------------------------------------


def test_no_protection_and_no_rules_is_medium_on_an_active_repo():
    routes = healthy_routes()
    del routes["repos/octo/widget/branches/main/protection"]  # 404
    findings, ctx = run(routes)
    assert [f.key for f in findings] == ["no-branch-protection"]
    finding = findings[0]
    assert finding.severity == "medium"
    assert finding.id == "settings:widget:no-branch-protection"
    assert finding.evidence["active"] is True
    assert finding.evidence["pushed_at"] == RECENT
    assert ctx.errors == []


def test_no_protection_is_low_on_a_quiet_repo_with_the_same_key():
    routes = healthy_routes(pushed_at=OLD)
    del routes["repos/octo/widget/branches/main/protection"]
    del routes["repos/octo/widget/rules/branches/main"]  # 404 here too
    findings, _ = run(routes)
    assert [(f.key, f.severity) for f in findings] == [("no-branch-protection", "low")]


def test_active_days_threshold():
    routes = healthy_routes(pushed_at=OLD)
    del routes["repos/octo/widget/branches/main/protection"]
    findings, _ = run(routes, thresholds={"settings_active_days": 365})
    assert findings[0].severity == "medium"
    routes["repos/octo/widget"]["pushed_at"] = RECENT
    findings, _ = run(routes, thresholds={"settings_active_days": 2})
    assert findings[0].severity == "low"


def test_ruleset_alone_counts_as_protection():
    routes = healthy_routes()
    del routes["repos/octo/widget/branches/main/protection"]
    routes["repos/octo/widget/rules/branches/main"] = [
        {"type": "pull_request", "ruleset_id": 7},
        {"type": "required_status_checks", "ruleset_id": 7},
    ]
    findings, _ = run(routes, files={("widget", ".github/workflows/ci.yml"): "on: push\n"})
    assert findings == []


def test_default_branch_comes_from_the_repo_response():
    routes = healthy_routes(default_branch="release/1.x")
    del routes["repos/octo/widget/branches/main/protection"]
    del routes["repos/octo/widget/rules/branches/main"]
    routes["repos/octo/widget/branches/release%2F1.x/protection"] = PROTECTION
    findings, ctx = run(routes)
    assert findings == []
    assert ("get", "repos/octo/widget/branches/release%2F1.x/protection", None) in ctx.gh.calls


def test_protection_without_required_checks_on_a_repo_with_workflows_is_low():
    routes = healthy_routes()
    routes["repos/octo/widget/branches/main/protection"] = {"required_status_checks": None}
    workflows = {("widget", ".github/workflows/ci.yml"): "on: push\n"}
    findings, _ = run(routes, files=workflows)
    assert [(f.key, f.severity) for f in findings] == [("no-required-status-checks", "low")]

    # Same when the classic rule exists but lists no checks.
    routes["repos/octo/widget/branches/main/protection"] = {
        "required_status_checks": {"strict": True, "contexts": [], "checks": []}
    }
    findings, _ = run(routes, files=workflows)
    assert [f.key for f in findings] == ["no-required-status-checks"]

    # No workflows: nothing could be required, so nothing to say.
    findings, _ = run(routes)
    assert findings == []

    # A ruleset that requires checks satisfies it.
    routes["repos/octo/widget/rules/branches/main"] = [{"type": "required_status_checks"}]
    findings, _ = run(routes, files=workflows)
    assert findings == []


UPGRADE = (
    "gh: Upgrade to GitHub Pro or make this repository public to enable this feature. (HTTP 403)"
)
RATE_LIMITS = (
    "gh: API rate limit exceeded for user ID 1. (HTTP 403)",
    "gh: You have exceeded a secondary rate limit. Please wait a few minutes. (HTTP 403)",
)
NO_PERMISSION = "gh: Resource not accessible by personal access token (HTTP 403)"
BRANCH_CHECKS = {
    "no-branch-protection",
    "no-required-status-checks",
    "branch-protection-unavailable",
}


def test_plan_upgrade_403_on_a_private_repo_is_info_not_a_missing_protection_claim():
    upgrade = UPGRADE
    routes = healthy_routes(private=True, visibility="private", security_and_analysis=None)
    routes["repos/octo/widget/branches/main/protection"] = GHError(upgrade, 403)
    routes["repos/octo/widget/rules/branches/main"] = GHError(upgrade, 403)
    findings, ctx = run(routes)
    assert [(f.key, f.severity) for f in findings] == [("branch-protection-unavailable", "info")]
    assert ctx.errors == []

    # Protection unreadable but an empty rules list: still not a claim.
    routes["repos/octo/widget/rules/branches/main"] = []
    findings, _ = run(routes)
    assert [f.key for f in findings] == ["branch-protection-unavailable"]


def test_403_on_a_public_repo_is_an_error_and_other_checks_still_run():
    # Even the plan wording: a public repo always has branch protection.
    for message in (NO_PERMISSION, UPGRADE):
        routes = healthy_routes(license=None)
        routes["repos/octo/widget/branches/main/protection"] = GHError(message, 403)
        routes["repos/octo/widget/secret-scanning/alerts"] = [{"number": 1}]
        findings, ctx = run(routes)
        assert {f.key for f in findings} == {"no-license", "secret-scanning-alerts"}
        assert {(e.collector, e.repo) for e in ctx.errors} == {("settings", "widget")}
        assert {e.check for e in ctx.errors} == BRANCH_CHECKS


def test_a_403_that_is_not_the_plan_message_is_unread_on_a_private_repo():
    # A rate limit (or a missing permission) used to look exactly like "the
    # plan does not include branch protection" and resolve real findings.
    for message in (*RATE_LIMITS, NO_PERMISSION, "gh: Forbidden (HTTP 403)"):
        routes = healthy_routes(private=True, visibility="private", security_and_analysis=None)
        routes["repos/octo/widget/branches/main/protection"] = GHError(message, 403)
        routes["repos/octo/widget/rules/branches/main"] = GHError(message, 403)
        findings, ctx = run(routes)
        assert findings == [], message
        assert {e.check for e in ctx.errors} == BRANCH_CHECKS
        assert all(e.repo == "widget" for e in ctx.errors)

    # One call rate limited, the other answering "absent": still unread.
    routes = healthy_routes()
    del routes["repos/octo/widget/branches/main/protection"]
    routes["repos/octo/widget/rules/branches/main"] = GHError(RATE_LIMITS[1], 403)
    findings, ctx = run(routes)
    assert findings == []
    assert {e.check for e in ctx.errors} == BRANCH_CHECKS


def test_plan_message_on_one_call_and_a_rate_limit_on_the_other_is_unread():
    routes = healthy_routes(private=True, visibility="private", security_and_analysis=None)
    routes["repos/octo/widget/branches/main/protection"] = GHError(UPGRADE, 403)
    routes["repos/octo/widget/rules/branches/main"] = GHError(RATE_LIMITS[0], 403)
    findings, ctx = run(routes)
    assert findings == []
    assert {e.check for e in ctx.errors} == BRANCH_CHECKS


def test_protection_read_but_rules_unread_only_leaves_required_checks_open():
    workflows = {("widget", ".github/workflows/ci.yml"): "on: push\n"}
    # Protection already requires a check: the answer is known, nothing unread.
    routes = healthy_routes()
    routes["repos/octo/widget/rules/branches/main"] = GHError(RATE_LIMITS[0], 403)
    findings, ctx = run(routes, files=workflows)
    assert findings == []
    assert ctx.errors == []

    # Protection requires nothing; the unread rules might. Say neither.
    routes["repos/octo/widget/branches/main/protection"] = {"required_status_checks": None}
    findings, ctx = run(routes, files=workflows)
    assert findings == []
    assert [e.check for e in ctx.errors] == ["no-required-status-checks"]


def test_server_error_reading_protection_is_scoped_too():
    routes = healthy_routes(license=None)
    routes["repos/octo/widget/branches/main/protection"] = GHError("gh: Bad Gateway (HTTP 502)", 502)
    findings, ctx = run(routes)
    assert [f.key for f in findings] == ["no-license"]
    assert {e.check for e in ctx.errors} == BRANCH_CHECKS


# -- secret scanning switches ------------------------------------------------


def test_public_repo_with_push_protection_off_is_medium_and_names_it():
    routes = healthy_routes(
        security_and_analysis={
            "secret_scanning": {"status": "enabled"},
            "secret_scanning_push_protection": {"status": "disabled"},
        }
    )
    findings, _ = run(routes)
    assert [(f.key, f.severity) for f in findings] == [("secret-scanning", "medium")]
    assert findings[0].title == "Public repo with push protection off"
    assert findings[0].evidence == {"secret_scanning": "enabled", "push_protection": "disabled"}


def test_public_repo_with_both_off_is_one_finding_with_the_same_key():
    routes = healthy_routes(
        security_and_analysis={
            "secret_scanning": {"status": "disabled"},
            "secret_scanning_push_protection": {"status": "disabled"},
        }
    )
    findings, _ = run(routes)
    assert [f.key for f in findings] == ["secret-scanning"]
    assert findings[0].title == "Public repo with secret scanning and push protection off"


def test_private_repo_with_scanning_off_is_not_flagged():
    routes = healthy_routes(
        private=True,
        visibility="private",
        license=None,
        security_and_analysis={"secret_scanning": {"status": "disabled"}},
    )
    findings, _ = run(routes)
    assert findings == []


def test_public_repo_without_security_block_says_not_visible():
    routes = healthy_routes()
    del routes["repos/octo/widget"]["security_and_analysis"]
    findings, _ = run(routes)
    assert [(f.key, f.severity) for f in findings] == [("security-settings-not-visible", "info")]


# -- vulnerability alerts ----------------------------------------------------


def test_the_dependabot_alerts_switch_belongs_to_the_deps_collector():
    # deps reports `alerts-disabled`; a second finding here for the same
    # switch was an echo, and cost a call per repo.
    routes = healthy_routes()
    findings, ctx = run(routes)  # the vulnerability-alerts route is absent: 404
    assert findings == []
    assert ctx.errors == []
    assert not [c for c in ctx.gh.calls if "vulnerability-alerts" in c[1]]


# -- secret scanning alerts --------------------------------------------------


def test_open_secret_alerts_are_critical_with_count_only():
    routes = healthy_routes()
    seen_params = []

    def alerts(params):
        seen_params.append(params)
        return [
            {
                "number": n,
                "state": "open",
                "secret_type": "example_token",
                "secret": "hunter2-do-not-leak",
                "html_url": "https://github.com/octo/widget/security/secret-scanning/1",
                "first_location_detected": {"path": "deploy/prod.env", "start_line": 3},
            }
            for n in (1, 2)
        ]

    routes["repos/octo/widget/secret-scanning/alerts"] = alerts
    findings, _ = run(routes)
    assert [(f.key, f.severity) for f in findings] == [("secret-scanning-alerts", "critical")]
    finding = findings[0]
    assert finding.evidence == {"open_alerts": 2, "count_is_lower_bound": False}
    dumped = json.dumps(finding.to_dict())
    assert "hunter2" not in dumped
    assert "prod.env" not in dumped
    assert "example_token" not in dumped
    assert finding.url == "https://github.com/octo/widget/security/secret-scanning"
    assert seen_params[0]["state"] == "open"
    assert seen_params[0]["hide_secret"] is True


def test_secret_alert_key_is_stable_as_the_count_changes():
    routes = healthy_routes()
    routes["repos/octo/widget/secret-scanning/alerts"] = [{"number": 1}]
    one, _ = run(routes)
    routes["repos/octo/widget/secret-scanning/alerts"] = [{"number": n} for n in range(5)]
    five, _ = run(routes)
    assert [f.id for f in one] == [f.id for f in five] == ["settings:widget:secret-scanning-alerts"]
    assert "5" in five[0].detail and "5" not in five[0].title


def test_secret_alerts_api_saying_disabled_is_not_an_error():
    for error in (
        None,
        GHError("gh: Secret scanning is disabled on this repository. (HTTP 404)", 404),
        GHError("gh: Secret scanning is disabled on this repository. (HTTP 403)", 403),
    ):
        routes = healthy_routes()
        if error is None:
            del routes["repos/octo/widget/secret-scanning/alerts"]
        else:
            routes["repos/octo/widget/secret-scanning/alerts"] = error
        findings, ctx = run(routes)
        assert findings == []
        assert ctx.errors == []


def test_secret_alerts_403_or_failure_is_unread_never_clean():
    # A critical finding must not resolve because of a rate limit.
    for error in (
        *(GHError(message, 403) for message in RATE_LIMITS),
        GHError(NO_PERMISSION, 403),
        GHError("gh: Bad Gateway (HTTP 502)", 502),
        GHError("gh timed out after 60.0s"),
    ):
        routes = healthy_routes(license=None)
        routes["repos/octo/widget/secret-scanning/alerts"] = error
        findings, ctx = run(routes)
        assert [f.key for f in findings] == ["no-license"]  # the rest still ran
        assert [(e.repo, e.check) for e in ctx.errors] == [("widget", "secret-scanning-alerts")]


def test_errors_still_land_on_a_context_without_the_check_argument():
    class OldContext(Context):
        def error(self, collector, repo, message):  # the signature before `check`
            super().error(collector, repo, message)

    routes = healthy_routes()
    routes["repos/octo/widget/secret-scanning/alerts"] = GHError(RATE_LIMITS[0], 403)
    gh = FakeGH(owner="octo", routes=routes)
    ctx = OldContext(gh=gh, config=Config(owner="octo"), repos=[Repo(name="widget")], now=NOW)
    assert settings.collect(ctx) == []
    assert [(e.collector, e.repo) for e in ctx.errors] == [("settings", "widget")]


# -- license -----------------------------------------------------------------


def test_public_repo_without_license_is_info():
    findings, _ = run(healthy_routes(license=None))
    assert [(f.key, f.severity) for f in findings] == [("no-license", "info")]


# -- fleet behavior ----------------------------------------------------------


def test_one_repo_failing_reports_an_error_and_keeps_the_other():
    routes = healthy_routes("widget", license=None)
    routes["repos/octo/gadget"] = GHError("Server Error", 500)
    findings, ctx = run(routes, repos=("gadget", "widget"))
    assert [f.id for f in findings] == ["settings:widget:no-license"]
    assert [(e.collector, e.repo) for e in ctx.errors] == [("settings", "gadget")]
    assert "Server Error" in ctx.errors[0].message


def test_unreadable_workflow_listing_is_an_error_for_that_check_only():
    class NoListing(FakeGH):
        def ls(self, repo, path="", ref=None):
            raise GHError("gh: Bad Gateway (HTTP 502)", 502)

    routes = healthy_routes(license=None)
    routes["repos/octo/widget/branches/main/protection"] = {"required_status_checks": None}
    gh = NoListing(owner="octo", routes=routes)
    ctx = Context(gh=gh, config=Config(owner="octo"), repos=[Repo(name="widget")], now=NOW)
    findings = settings.collect(ctx)
    assert [f.key for f in findings] == ["no-license"]
    assert [(e.repo, e.check) for e in ctx.errors] == [("widget", "no-required-status-checks")]


def test_bare_repo_with_everything_off():
    routes = {
        "repos/octo/widget": repo_json(
            license=None,
            security_and_analysis={
                "secret_scanning": {"status": "disabled"},
                "secret_scanning_push_protection": {"status": "disabled"},
            },
        )
    }
    findings, ctx = run(routes)
    assert {f.key: f.severity for f in findings} == {
        "no-branch-protection": "medium",
        "secret-scanning": "medium",
        "no-license": "info",
    }
    assert ctx.errors == []


def test_titles_do_not_change_with_the_default_branch_name():
    def findings_for(branch):
        quoted = branch.replace("/", "%2F")
        routes = healthy_routes(default_branch=branch)
        del routes["repos/octo/widget/branches/main/protection"]
        del routes["repos/octo/widget/rules/branches/main"]
        unprotected, _ = run(dict(routes))
        routes[f"repos/octo/widget/branches/{quoted}/protection"] = {"required_status_checks": None}
        unchecked, _ = run(routes, files={("widget", ".github/workflows/ci.yml"): "on: push\n"})
        return by_key(unprotected)["no-branch-protection"], by_key(unchecked)[
            "no-required-status-checks"
        ]

    for branch in ("main", "master", "release/1.x"):
        unprotected, unchecked = findings_for(branch)
        assert unprotected.title == "Default branch has no branch protection and no ruleset"
        assert unchecked.title == "Default branch is protected but no status check is required"
        for finding in (unprotected, unchecked):
            assert finding.evidence["branch"] == branch
            assert branch in finding.detail
