from __future__ import annotations

from datetime import UTC, datetime

import pytest

from muster.collectors import Context, deps
from muster.config import Config
from muster.gh import GHError
from muster.models import Repo
from muster.testing import FakeGH

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

DEPENDABOT_ACTIONS_ONLY = """\
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
"""

DEPENDABOT_UV = """\
version: 2
updates:
  - package-ecosystem: "uv"
    directory: "/"
    schedule: {interval: weekly}
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule: {interval: weekly}
"""

ALERTS_PATH = "repos/octo/{}/dependabot/alerts"


def alert(package, severity, ghsa, ecosystem="pip"):
    return {
        "number": 1,
        "state": "open",
        "dependency": {"package": {"ecosystem": ecosystem, "name": package}, "scope": "runtime"},
        "security_advisory": {"ghsa_id": ghsa, "severity": severity, "summary": "something bad"},
        "security_vulnerability": {
            "package": {"ecosystem": ecosystem, "name": package},
            "severity": severity,
        },
    }


def run(files=None, routes=None, repos=("widget",), thresholds=None):
    routes = dict(routes or {})
    for name in repos:
        routes.setdefault(ALERTS_PATH.format(name), [])
    gh = FakeGH(routes=routes, files=files or {})
    config = Config(owner="octo", workers=2, thresholds=thresholds or {})
    ctx = Context(gh=gh, config=config, repos=[Repo(name=n) for n in repos], now=NOW)
    findings = deps.collect(ctx)
    return findings, ctx, gh


def by_key(findings, repo="widget"):
    return {f.key: f for f in findings if f.repo == repo}


# -- ecosystem detection -------------------------------------------------------


def test_detect_ecosystems_from_names():
    names = [
        "pyproject.toml",
        "requirements-dev.txt",
        "package.json",
        "Cargo.toml",
        "go.mod",
        "Dockerfile",
        "Dockerfile.arm64",
        "web.Dockerfile",
        "README.md",
        "docker/",
        "requirements.in",
    ]
    found = deps.detect_ecosystems(names)
    assert set(found) == {"pip", "npm", "cargo", "gomod", "docker"}
    assert found["docker"] == ["Dockerfile", "Dockerfile.arm64", "web.Dockerfile"]
    assert found["pip"] == ["pyproject.toml", "requirements-dev.txt"]


def test_configured_ecosystems_rejects_garbage():
    assert deps.configured_ecosystems(DEPENDABOT_UV) == {"uv", "github-actions"}
    assert deps.configured_ecosystems("version: 2\n") == set()
    with pytest.raises(ValueError, match="YAML"):
        deps.configured_ecosystems("updates: [unclosed")
    with pytest.raises(ValueError, match="mapping"):
        deps.configured_ecosystems("- just\n- a list\n")


# -- dependabot config -----------------------------------------------------------


def test_no_dependabot_config_is_one_low_finding():
    files = {
        ("widget", "pyproject.toml"): "[project]\nname='widget'\n",
        ("widget", "Dockerfile"): "FROM alpine:3.20\n",
        ("widget", ".github/workflows/ci.yml"): "on: push\n",
    }
    findings, ctx, _ = run(files)
    assert not ctx.errors
    assert len(findings) == 1
    finding = findings[0]
    assert finding.id == "deps:widget:dependabot-config"
    assert finding.severity == "low"
    assert finding.title == "No Dependabot config"
    assert finding.evidence["missing"] == ["pip", "docker", "github-actions"]
    assert finding.url == "https://github.com/octo/widget"


def test_missing_ecosystems_are_listed_in_one_finding():
    files = {
        ("widget", "requirements.txt"): "flask==3.0.0\n",
        ("widget", "frontend/package.json"): "{}",
        ("widget", "docker/Dockerfile"): "FROM alpine:3.20\n",
        ("widget", ".github/workflows/ci.yaml"): "on: push\n",
        ("widget", ".github/dependabot.yml"): DEPENDABOT_ACTIONS_ONLY,
    }
    findings, ctx, _ = run(files)
    assert not ctx.errors
    assert [f.key for f in findings] == ["dependabot-config"]
    finding = findings[0]
    assert finding.severity == "low"
    assert finding.title == "Dependabot config does not cover pip, npm, and docker"
    assert finding.evidence["configured"] == ["github-actions"]
    assert finding.evidence["missing"] == ["pip", "npm", "docker"]
    assert finding.evidence["detected_from"]["npm"] == ["frontend/package.json"]
    assert finding.url.endswith("/blob/main/.github/dependabot.yml")


def test_uv_ecosystem_satisfies_python_when_uv_lock_exists():
    files = {
        ("widget", "pyproject.toml"): "[project]\nname='widget'\n",
        ("widget", "uv.lock"): "version = 1\n",
        ("widget", ".github/workflows/ci.yml"): "on: push\n",
        ("widget", ".github/dependabot.yml"): DEPENDABOT_UV,
    }
    findings, ctx, _ = run(files)
    assert findings == []
    assert not ctx.errors


def test_uv_ecosystem_does_not_satisfy_python_without_uv_lock():
    files = {
        ("widget", "requirements.txt"): "flask==3.0.0\n",
        ("widget", ".github/workflows/ci.yml"): "on: push\n",
        ("widget", ".github/dependabot.yml"): DEPENDABOT_UV,
    }
    findings, _, _ = run(files)
    assert [f.evidence["missing"] for f in findings] == [["pip"]]


def test_yaml_spelling_and_full_coverage_is_clean():
    files = {
        ("widget", "package.json"): "{}",
        ("widget", "Cargo.toml"): "[package]\n",
        ("widget", "go.mod"): "module example.com/widget\n",
        ("widget", ".github/dependabot.yaml"): (
            "version: 2\nupdates:\n"
            "  - {package-ecosystem: npm, directory: /}\n"
            "  - {package-ecosystem: cargo, directory: /}\n"
            "  - {package-ecosystem: gomod, directory: /}\n"
        ),
    }
    findings, ctx, _ = run(files)
    assert findings == []
    assert not ctx.errors


def test_unparseable_config_is_reported_not_crashed():
    files = {
        ("widget", "package.json"): "{}",
        ("widget", ".github/dependabot.yml"): "updates: [unclosed",
    }
    findings, ctx, _ = run(files)
    assert not ctx.errors
    assert findings[0].key == "dependabot-config"
    assert findings[0].title == "Dependabot config cannot be parsed"


def test_repo_with_no_ecosystems_gets_no_config_finding():
    findings, ctx, gh = run({("widget", "README.md"): "# widget\n"})
    assert findings == []
    assert not ctx.errors
    assert len(gh.calls) <= 2


def test_api_call_budget_per_repo():
    files = {
        ("widget", "pyproject.toml"): "",
        ("widget", "backend/requirements.txt"): "",
        ("widget", "frontend/package.json"): "{}",
        ("widget", "server/go.mod"): "",
        ("widget", "client/package.json"): "{}",
        ("widget", "web/package.json"): "{}",
        ("widget", ".github/workflows/ci.yml"): "on: push\n",
        ("widget", ".github/dependabot.yml"): DEPENDABOT_ACTIONS_ONLY,
    }
    findings, _, gh = run(files)
    assert len(gh.calls) <= 10
    # Only the first three subdirectories are listed, so web/ is not seen.
    assert ("ls", "widget:web", None) not in gh.calls
    assert findings[0].evidence["missing"] == ["pip", "npm", "gomod"]


# -- alerts ------------------------------------------------------------------------


def test_alerts_roll_up_per_repo_with_worst_severity():
    alerts = [
        alert("jinja2", "medium", "GHSA-aaaa-aaaa-aaaa"),
        alert("jinja2", "high", "GHSA-bbbb-bbbb-bbbb"),
        alert("requests", "medium", "GHSA-cccc-cccc-cccc"),
        alert("lodash", "critical", "GHSA-dddd-dddd-dddd", ecosystem="npm"),
        alert("idna", "low", "GHSA-eeee-eeee-eeee"),
    ]
    findings, ctx, gh = run(
        routes={ALERTS_PATH.format("widget"): alerts}, thresholds={"deps_top_packages": 2}
    )
    assert not ctx.errors
    assert [f.key for f in findings] == ["alerts"]
    finding = findings[0]
    assert finding.severity == "critical"
    assert finding.title == "5 open Dependabot alerts (worst: critical)"
    assert finding.evidence["by_severity"] == {"critical": 1, "high": 1, "medium": 2, "low": 1}
    assert [p["package"] for p in finding.evidence["top_packages"]] == ["lodash", "jinja2"]
    assert finding.evidence["top_packages"][1]["alerts"] == 2
    assert finding.evidence["top_packages"][1]["worst"] == "high"
    assert finding.url == "https://github.com/octo/widget/security/dependabot"
    call = next(c for c in gh.calls if c[1].endswith("/dependabot/alerts"))
    assert call[2] == {"state": "open"}


def test_alert_key_is_stable_when_counts_change():
    one, _, _ = run(routes={ALERTS_PATH.format("widget"): [alert("a", "low", "GHSA-1")]})
    two, _, _ = run(
        routes={
            ALERTS_PATH.format("widget"): [alert("a", "low", "GHSA-1"), alert("b", "high", "G-2")]
        }
    )
    assert one[0].id == two[0].id == "deps:widget:alerts"
    assert (one[0].severity, two[0].severity) == ("low", "high")


def test_alerts_disabled_403_is_a_medium_finding():
    routes = {
        ALERTS_PATH.format("widget"): GHError(
            "gh: Dependabot alerts are disabled for this repository. (HTTP 403)", 403
        )
    }
    findings, ctx, _ = run(routes=routes)
    assert not ctx.errors
    assert [(f.key, f.severity) for f in findings] == [("alerts-disabled", "medium")]
    assert findings[0].title == "Dependabot alerts are not enabled"


def test_alerts_403_token_cannot_see_is_an_error_not_a_finding():
    routes = {
        ALERTS_PATH.format("widget"): GHError(
            "gh: Resource not accessible by personal access token (HTTP 403)", 403
        )
    }
    findings, ctx, _ = run(routes=routes)
    assert findings == []
    assert len(ctx.errors) == 1
    error = ctx.errors[0]
    assert (error.collector, error.repo) == ("deps", "widget")
    assert "token cannot see them" in error.message


def test_alerts_404_is_an_error_and_other_repos_carry_on():
    routes = {
        ALERTS_PATH.format("widget"): GHError("gh: Not Found (HTTP 404)", 404),
        ALERTS_PATH.format("gadget"): [alert("flask", "high", "GHSA-ffff-ffff-ffff")],
    }
    files = {("widget", "package.json"): "{}"}
    findings, ctx, _ = run(files, routes, repos=("widget", "gadget"))
    assert [(e.repo, "HTTP 404" in e.message) for e in ctx.errors] == [("widget", True)]
    # The config check for the same repo still reports.
    assert set(by_key(findings, "widget")) == {"dependabot-config"}
    assert by_key(findings, "gadget")["alerts"].severity == "high"


def test_alerts_403_with_unknown_message_says_it_cannot_tell():
    routes = {ALERTS_PATH.format("widget"): GHError("gh: Forbidden (HTTP 403)", 403)}
    findings, ctx, _ = run(routes=routes)
    assert findings == []
    assert "cannot tell" in ctx.errors[0].message


def test_alerts_server_error_is_reported_per_repo():
    routes = {ALERTS_PATH.format("widget"): GHError("gh: Server Error (HTTP 502)", 502)}
    findings, ctx, _ = run(routes=routes)
    assert findings == []
    assert [(e.repo, e.message.startswith("alerts:")) for e in ctx.errors] == [("widget", True)]


def test_only_get_style_calls_are_made():
    files = {("widget", "package.json"): "{}", ("widget", ".github/workflows/ci.yml"): ""}
    _, _, gh = run(files)
    assert {c[0] for c in gh.calls} <= {"ls", "file", "get_paged"}


# -- errors name the check they cover ----------------------------------------


def test_alerts_failure_shields_only_the_alerts_keys():
    # A token that can never see alerts errors every night. That must not
    # keep the unrelated dependabot-config finding from resolving.
    routes = {
        ALERTS_PATH.format("widget"): GHError(
            "gh: Resource not accessible by personal access token (HTTP 403)", 403
        )
    }
    findings, ctx, _ = run({("widget", "package.json"): "{}"}, routes)
    assert [f.key for f in findings] == ["dependabot-config"]
    assert [(e.repo, e.check) for e in ctx.errors] == [("widget", "alerts")]


@pytest.mark.parametrize(
    "error",
    [
        GHError("gh: Not Found (HTTP 404)", 404),
        GHError("gh: Forbidden (HTTP 403)", 403),
        GHError("gh: API rate limit exceeded for user ID 1. (HTTP 403)", 403),
        GHError("gh: Server Error (HTTP 502)", 502),
        GHError("gh timed out after 60.0s"),
    ],
)
def test_every_kind_of_alerts_failure_carries_the_alerts_check(error):
    findings, ctx, _ = run(routes={ALERTS_PATH.format("widget"): error})
    assert findings == []
    assert [e.check for e in ctx.errors] == ["alerts"]


def test_only_githubs_own_wording_counts_as_alerts_disabled():
    routes = {
        ALERTS_PATH.format("widget"): GHError(
            "gh: Access to this resource has been disabled by policy (HTTP 403)", 403
        )
    }
    findings, ctx, _ = run(routes=routes)
    assert findings == []
    assert [e.check for e in ctx.errors] == ["alerts"]


def test_config_read_failure_shields_only_the_config_key():
    class NoListing(FakeGH):
        def ls(self, repo, path="", ref=None):
            raise GHError("gh: Server Error (HTTP 502)", 502)

    gh = NoListing(routes={ALERTS_PATH.format("widget"): [alert("flask", "high", "GHSA-f")]})
    ctx = Context(gh=gh, config=Config(owner="octo"), repos=[Repo(name="widget")], now=NOW)
    findings = deps.collect(ctx)
    assert [f.key for f in findings] == ["alerts"]
    assert [(e.repo, e.check) for e in ctx.errors] == [("widget", "dependabot-config")]


def test_errors_still_land_on_a_context_without_the_check_argument():
    class OldContext(Context):
        def error(self, collector, repo, message):  # the signature before `check`
            super().error(collector, repo, message)

    gh = FakeGH(routes={ALERTS_PATH.format("widget"): GHError("gh: Forbidden (HTTP 403)", 403)})
    ctx = OldContext(gh=gh, config=Config(owner="octo"), repos=[Repo(name="widget")], now=NOW)
    assert deps.collect(ctx) == []
    assert [(e.collector, e.repo) for e in ctx.errors] == [("deps", "widget")]
