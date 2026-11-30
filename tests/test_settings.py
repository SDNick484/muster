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
        f"{base}/vulnerability-alerts": None,  # 204, empty body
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


def test_403_on_a_private_repo_is_info_not_a_missing_protection_claim():
    upgrade = "Upgrade to GitHub Pro or make this repository public to enable this feature."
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
    routes = healthy_routes(license=None)
    routes["repos/octo/widget/branches/main/protection"] = GHError("Resource not accessible", 403)
    findings, ctx = run(routes)
    assert [f.key for f in findings] == ["no-license"]
    assert [(e.collector, e.repo) for e in ctx.errors] == [("settings", "widget")]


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


def test_vulnerability_alerts_off_is_low():
    routes = healthy_routes()
    del routes["repos/octo/widget/vulnerability-alerts"]  # 404 = off
    findings, _ = run(routes)
    assert [(f.key, f.severity) for f in findings] == [("vulnerability-alerts-off", "low")]


def test_vulnerability_alerts_403_is_not_visible_and_silent():
    routes = healthy_routes()
    routes["repos/octo/widget/vulnerability-alerts"] = GHError("Forbidden", 403)
    findings, ctx = run(routes)
    assert findings == []
    assert ctx.errors == []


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


def test_secret_alerts_api_404_or_403_is_not_an_error():
    for error in (
        None,
        GHError("Secret scanning is disabled on this repository.", 404),
        GHError("Resource not accessible by personal access token", 403),
    ):
        routes = healthy_routes()
        if error is None:
            del routes["repos/octo/widget/secret-scanning/alerts"]
        else:
            routes["repos/octo/widget/secret-scanning/alerts"] = error
        findings, ctx = run(routes)
        assert findings == []
        assert ctx.errors == []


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


def test_500_from_a_sub_check_is_an_error_for_that_repo_only():
    routes = {**healthy_routes("widget"), **healthy_routes("gadget", license=None)}
    routes["repos/octo/widget/vulnerability-alerts"] = GHError("Bad Gateway", 502)
    findings, ctx = run(routes, repos=("gadget", "widget"))
    assert [f.id for f in findings] == ["settings:gadget:no-license"]
    assert [e.repo for e in ctx.errors] == ["widget"]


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
        "vulnerability-alerts-off": "low",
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
