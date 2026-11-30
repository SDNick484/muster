"""Core plumbing: the GitHub wrapper's guards, config, discovery, and orchestration."""

from __future__ import annotations

import subprocess
import sys
import types
from datetime import UTC, datetime

import pytest

from muster import collect, collectors
from muster.config import Config, ConfigError, load_config
from muster.gh import GhCli, GHError, check_repo_path, check_segment
from muster.models import Facts, Finding, Repo
from muster.testing import FakeGH

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


# -- gh guards ---------------------------------------------------------------


@pytest.mark.parametrize("bad", ["", "..", ".", "a/b", "a b", "a?b", "-x;rm"])
def test_check_segment_refuses(bad):
    with pytest.raises(GHError):
        check_segment(bad, "repo")


@pytest.mark.parametrize("bad", ["", "/etc/passwd", "a/../b", "a//b", "a?ref=x", "a#b", "a\nb"])
def test_check_repo_path_refuses(bad):
    with pytest.raises(GHError):
        check_repo_path(bad)


def test_check_repo_path_accepts_normal_paths():
    assert check_repo_path(".github/workflows/ci.yml") == ".github/workflows/ci.yml"


class _Recorder:
    def __init__(self, stdout="{}", returncode=0, stderr=""):
        self.calls = []
        self.result = types.SimpleNamespace(stdout=stdout, returncode=returncode, stderr=stderr)

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        return self.result


def test_every_request_is_a_get(monkeypatch):
    rec = _Recorder(stdout="[]")
    monkeypatch.setattr(subprocess, "run", rec)
    gh = GhCli("octo")
    gh.get("repos/octo/widget", {"state": "open", "flag": True, "skip": None})
    gh.get_paged("repos/octo/widget/pulls")
    gh.get_text("repos/octo/widget/actions/jobs/1/logs")
    gh.repo_get("widget", "branches/main")
    gh.file("widget", "README.md")
    gh.ls("widget", ".github")
    assert len(rec.calls) == 6
    for cmd in rec.calls:
        assert cmd[:4] == ["gh", "api", "--method", "GET"]
        assert "-X" not in cmd and "--input" not in cmd
    assert "-f" in rec.calls[0] and "state=open" in rec.calls[0] and "flag=true" in rec.calls[0]
    assert not any(arg.startswith("skip=") for arg in rec.calls[0])


def test_api_path_guards(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _Recorder())
    gh = GhCli("octo")
    for bad in ("/repos/octo/widget", "https://example.com/x", "repos/octo/../other"):
        with pytest.raises(GHError):
            gh.get(bad)
    with pytest.raises(GHError):
        gh.repo_get("other/escape")
    with pytest.raises(GHError):
        GhCli("octo/evil")


def test_404_is_absent_for_files_and_status_is_parsed(monkeypatch):
    monkeypatch.setattr(
        subprocess, "run", _Recorder(returncode=1, stderr="gh: Not Found (HTTP 404)\n")
    )
    gh = GhCli("octo")
    assert gh.file("widget", "nope.txt") is None
    assert gh.ls("widget", "nope") == []
    with pytest.raises(GHError) as info:
        gh.get("repos/octo/widget")
    assert info.value.status == 404


def test_other_errors_propagate_from_file(monkeypatch):
    monkeypatch.setattr(
        subprocess, "run", _Recorder(returncode=1, stderr="gh: Server Error (HTTP 500)\n")
    )
    with pytest.raises(GHError) as info:
        GhCli("octo").file("widget", "README.md")
    assert info.value.status == 500


def test_get_paged_flattens_lists_and_envelopes(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _Recorder(stdout="[[1,2],[3]]"))
    assert GhCli("octo").get_paged("x") == [1, 2, 3]
    monkeypatch.setattr(
        subprocess,
        "run",
        _Recorder(stdout='[{"total_count":3,"workflow_runs":[1,2]},{"total_count":3,"workflow_runs":[3]}]'),
    )
    assert GhCli("octo").get_paged("x", limit=2) == [1, 2]


# -- config ------------------------------------------------------------------


def test_config_from_env_only(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MUSTER_OWNER", "octo")
    monkeypatch.delenv("MUSTER_CONFIG", raising=False)
    monkeypatch.delenv("MUSTER_STATE_DIR", raising=False)
    cfg = load_config()
    assert cfg.owner == "octo" and "vulns" in cfg.collectors


def test_config_rejects_unknown_keys_and_collectors(tmp_path, monkeypatch):
    monkeypatch.delenv("MUSTER_OWNER", raising=False)
    path = tmp_path / "muster.yaml"
    path.write_text("owner: octo\nmodle: x\n")
    with pytest.raises(ConfigError, match="modle"):
        load_config(path)
    path.write_text("owner: octo\ncollectors: [ci, nope]\n")
    with pytest.raises(ConfigError, match="nope"):
        load_config(path)
    path.write_text("collectors: [ci]\n")
    with pytest.raises(ConfigError, match="owner"):
        load_config(path)
    with pytest.raises(ConfigError, match="no such file"):
        load_config(tmp_path / "absent.yaml")


# -- discovery and orchestration ---------------------------------------------


def _repo(name, **kw):
    base = {
        "name": name,
        "private": False,
        "fork": False,
        "archived": False,
        "default_branch": "main",
        "language": "Python",
        "pushed_at": "2026-05-30T00:00:00Z",
        "owner": {"login": "octo"},
    }
    return base | kw


def test_discover_filters_forks_archived_stale_and_excluded():
    listing = [
        _repo("widget"),
        _repo("gadget", private=True),
        _repo("forked", fork=True),
        _repo("old", archived=True),
        _repo("dusty", pushed_at="2020-01-01T00:00:00Z"),
        _repo("skipme"),
    ]
    gh = FakeGH(routes={"users/octo/repos": listing, "user/repos": listing})
    repos = collect.discover_repos(gh, Config(owner="octo", exclude=["skipme"]), NOW)
    assert [r.name for r in repos] == ["gadget", "widget"]
    only = collect.discover_repos(gh, Config(owner="octo", include=["dusty"], pushed_within_days=0), NOW)
    assert [r.name for r in only] == ["dusty"]


def test_discover_ignores_user_repos_for_a_different_login():
    public = [_repo("widget")]
    theirs = [_repo("secret", private=True, owner={"login": "someone-else"})]
    gh = FakeGH(routes={"users/octo/repos": public, "user/repos": theirs})
    assert [r.name for r in collect.discover_repos(gh, Config(owner="octo"), NOW)] == ["widget"]


def test_run_collectors_survives_a_crash_and_dedupes(monkeypatch):
    good = types.ModuleType("fake_good")
    good.collect = lambda ctx: [
        Finding("ci", "widget", "k", "low", "t"),
        Finding("ci", "widget", "k", "high", "t worse"),
        Finding("ci", "gadget", "k", "critical", "t"),
    ]
    bad = types.ModuleType("fake_bad")

    def boom(ctx):
        raise RuntimeError("kaput")

    bad.collect = boom
    monkeypatch.setitem(sys.modules, "fake_good", good)
    monkeypatch.setitem(sys.modules, "fake_bad", bad)
    monkeypatch.setitem(collectors.REGISTRY, "ci", "fake_good")
    monkeypatch.setitem(collectors.REGISTRY, "deps", "fake_bad")

    cfg = Config(owner="octo", collectors=["ci", "deps"])
    facts = collect.run_collectors(FakeGH(), cfg, now=NOW, repos=[Repo("widget"), Repo("gadget")])

    assert [f.id for f in facts.findings] == ["ci:gadget:k", "ci:widget:k"]
    assert facts.findings[1].severity == "high"
    assert len(facts.errors) == 1 and facts.errors[0].collector == "deps"
    assert "kaput" in facts.errors[0].message
    assert Facts.from_dict(facts.to_dict()).to_dict() == facts.to_dict()


def test_finding_rejects_unknown_severity():
    with pytest.raises(ValueError):
        Finding("ci", "widget", "k", "urgent", "t")


def test_settings_echo_of_disabled_alerts_is_dropped(monkeypatch):
    mod = types.ModuleType("fake_pair")
    mod.collect = lambda ctx: [
        Finding("deps", "widget", "alerts-disabled", "medium", "t"),
        Finding("settings", "widget", "vulnerability-alerts-off", "low", "t"),
        Finding("settings", "gadget", "vulnerability-alerts-off", "low", "t"),
    ]
    monkeypatch.setitem(sys.modules, "fake_pair", mod)
    monkeypatch.setitem(collectors.REGISTRY, "deps", "fake_pair")
    cfg = Config(owner="octo", collectors=["deps"])
    facts = collect.run_collectors(FakeGH(), cfg, now=NOW, repos=[Repo("widget"), Repo("gadget")])
    assert sorted(f.id for f in facts.findings) == [
        "deps:widget:alerts-disabled",
        "settings:gadget:vulnerability-alerts-off",
    ]
