"""Core plumbing: the GitHub wrapper's guards, config, discovery, and orchestration."""

from __future__ import annotations

import subprocess
import sys
import types
from datetime import UTC, datetime, timedelta

import pytest

from muster import collect, collectors
from muster.config import Config, ConfigError, load_config
from muster.gh import GhCli, GHError, check_repo_path, check_segment, is_rate_limit
from muster.models import Facts, Finding, Repo
from muster.testing import FakeGH

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


# -- gh guards ---------------------------------------------------------------


@pytest.mark.parametrize("bad", ["", "..", ".", "a/b", "a b", "a?b", "-x;rm"])
def test_check_segment_refuses(bad):
    with pytest.raises(GHError):
        check_segment(bad, "repo")


@pytest.mark.parametrize(
    "bad", ["", "/etc/passwd", "a/../b", "a//b", "a\nb", "a/./b", "%2e%2e/b", "a%2Fb", "a\\b", "a/"]
)
def test_check_repo_path_refuses(bad):
    with pytest.raises(GHError):
        check_repo_path(bad)


def test_check_repo_path_accepts_normal_paths():
    assert check_repo_path(".github/workflows/ci.yml") == ".github/workflows/ci.yml"
    # Odd but legitimate file names: GhCli percent-encodes them.
    for odd in ("docs/what now?.md", "notes/a#b.txt", "100%.md", "a b/c..d/...", "x/.y"):
        assert check_repo_path(odd) == odd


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


class _Pages:
    """Answers each `gh api` call with the next canned stdout."""

    def __init__(self, *stdouts):
        self.calls = []
        self.stdouts = list(stdouts)

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        return types.SimpleNamespace(stdout=self.stdouts.pop(0), returncode=0, stderr="")


def _with_headers(body, next_query=None):
    link = ""
    if next_query:
        link = (
            f'Link: <https://api.github.com/repositories/1/things?{next_query}>; rel="next",'
            ' <https://api.github.com/repositories/1/things?page=9>; rel="last"\n'
        )
    return f"HTTP/2.0 200 OK\nContent-Type: application/json\n{link}\n{body}"


def test_get_paged_small_limit_is_one_request_of_that_size(monkeypatch):
    pages = _Pages("[1,2,3]")
    monkeypatch.setattr(subprocess, "run", pages)
    assert GhCli("octo").get_paged("repos/octo/widget/things", {"state": "open", "per_page": 100}, limit=3) == [1, 2, 3]
    (cmd,) = pages.calls
    assert "per_page=3" in cmd and "state=open" in cmd
    assert "--paginate" not in cmd and "--slurp" not in cmd and "per_page=100" not in cmd


def test_get_paged_flattens_the_envelope(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _Pages('{"total_count":3,"workflow_runs":[1,2,3]}'))
    assert GhCli("octo").get_paged("repos/octo/widget/things", limit=2) == [1, 2]
    monkeypatch.setattr(subprocess, "run", _Pages('{"a":[1],"b":[2]}'))
    assert GhCli("octo").get_paged("repos/octo/widget/things", limit=5) == [{"a": [1], "b": [2]}]
    monkeypatch.setattr(subprocess, "run", _Pages(""))
    assert GhCli("octo").get_paged("repos/octo/widget/things", limit=5) == []


def test_get_paged_large_limit_stops_as_soon_as_the_limit_is_reached(monkeypatch):
    full = "[" + ",".join(["0"] * 100) + "]"
    pages = _Pages(
        _with_headers(full, "per_page=100&page=2"),
        _with_headers(full, "per_page=100&page=3"),
        _with_headers(full, "per_page=100&page=4"),
    )
    monkeypatch.setattr(subprocess, "run", pages)
    assert len(GhCli("octo").get_paged("repos/octo/widget/things", {"state": "open"}, limit=150)) == 150
    assert len(pages.calls) == 2  # the third page was never fetched
    for cmd in pages.calls:
        assert cmd[:5] == ["gh", "api", "--method", "GET", "repos/octo/widget/things"]
        assert "--paginate" not in cmd
    assert "state=open" in pages.calls[0] and "per_page=100" in pages.calls[0]
    assert "page=2" in pages.calls[1]


def test_get_paged_large_limit_stops_at_the_last_page_and_follows_cursors(monkeypatch):
    pages = _Pages(
        _with_headers('{"total_count":3,"alerts":[1,2]}', "per_page=100&after=Y3Vyc29y"),
        _with_headers('{"total_count":3,"alerts":[3]}'),
    )
    monkeypatch.setattr(subprocess, "run", pages)
    assert GhCli("octo").get_paged("repos/octo/widget/things", limit=300) == [1, 2, 3]
    assert len(pages.calls) == 2
    assert "after=Y3Vyc29y" in pages.calls[1]


def test_get_paged_never_follows_the_same_link_twice(monkeypatch):
    again = _with_headers("[1]", "per_page=100&page=2")
    pages = _Pages(again, again, again, again)
    monkeypatch.setattr(subprocess, "run", pages)
    assert GhCli("octo").get_paged("repos/octo/widget/things", limit=300) == [1, 1]
    assert len(pages.calls) == 2


def test_rate_limits_are_told_apart_from_refusals():
    assert is_rate_limit(GHError("gh: API rate limit exceeded for user ID 1. (HTTP 403)", 403))
    assert is_rate_limit(GHError("gh: You have exceeded a secondary rate limit (HTTP 403)", 403))
    assert is_rate_limit(GHError("gh: Too Many Requests (HTTP 429)", 429))
    assert not is_rate_limit(GHError("gh: Resource not accessible by token (HTTP 403)", 403))
    assert not is_rate_limit(GHError("gh timed out after 60.0s"))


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


@pytest.mark.parametrize(
    "failure",
    [
        GHError("gh timed out after 60.0s"),
        GHError("gh: Server Error (HTTP 502)", 502),
        GHError("gh: API rate limit exceeded for user ID 1. (HTTP 403)", 403),
        GHError("gh: You have exceeded a secondary rate limit. (HTTP 429)", 429),
    ],
)
def test_discover_fails_the_run_when_private_repos_cannot_be_listed(failure):
    gh = FakeGH(routes={"users/octo/repos": [_repo("widget")], "user/repos": failure})
    with pytest.raises(GHError, match="could not list private repos"):
        collect.discover_repos(gh, Config(owner="octo"), NOW)


@pytest.mark.parametrize("status", [401, 403, 404])
def test_discover_settles_for_public_repos_when_the_token_may_not_list_its_own(status):
    refused = GHError(f"gh: Resource not accessible by personal access token (HTTP {status})", status)
    gh = FakeGH(routes={"users/octo/repos": [_repo("widget")], "user/repos": refused})
    assert [r.name for r in collect.discover_repos(gh, Config(owner="octo"), NOW)] == ["widget"]


def test_discover_fails_when_the_public_listing_fails():
    gh = FakeGH(routes={"users/octo/repos": GHError("gh timed out after 60.0s")})
    with pytest.raises(GHError, match="could not list octo's repos"):
        collect.discover_repos(gh, Config(owner="octo"), NOW)


def test_discover_refuses_an_include_that_names_a_repo_outside_the_fleet():
    listing = [_repo("widget"), _repo("old", archived=True)]
    gh = FakeGH(routes={"users/octo/repos": listing, "user/repos": listing})
    with pytest.raises(ConfigError, match="not in the fleet: nope, old"):
        collect.discover_repos(gh, Config(owner="octo", include=["widget", "old", "nope"]), NOW)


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


def test_collectors_own_their_findings_and_none_are_filtered_between_them(monkeypatch):
    mod = types.ModuleType("fake_pair")
    mod.collect = lambda ctx: [
        Finding("deps", "widget", "alerts-disabled", "medium", "t"),
        Finding("settings", "widget", "vulnerability-alerts-off", "low", "t"),
    ]
    monkeypatch.setitem(sys.modules, "fake_pair", mod)
    monkeypatch.setitem(collectors.REGISTRY, "deps", "fake_pair")
    cfg = Config(owner="octo", collectors=["deps"])
    facts = collect.run_collectors(FakeGH(), cfg, now=NOW, repos=[Repo("widget")])
    assert len(facts.findings) == 2


def test_context_error_carries_an_optional_check():
    ctx = collectors.Context(gh=FakeGH(), config=Config(owner="octo"), repos=[], now=NOW)
    ctx.error("deps", "widget", "boom")
    ctx.error("deps", "widget", "x" * 400, check="alerts")
    assert [(e.repo, e.check) for e in ctx.errors] == [("widget", None), ("widget", "alerts")]
    assert len(ctx.errors[1].message) == 300


# -- the command line ----------------------------------------------------------


class _Clock(datetime):
    """datetime whose now() advances a minute per call, so runs never collide."""

    ticks = 0

    @classmethod
    def now(cls, tz=None):
        cls.ticks += 1
        return datetime(2026, 6, 1, 12, 0, tzinfo=UTC) + timedelta(minutes=cls.ticks)


class _World:
    """What the fake fleet looks like tonight; tests change it between runs."""

    def __init__(self):
        self.repos = ["gadget", "widget"]
        self.red = {"widget"}  # repos whose CI is red
        self.errors = []  # (repo, message, check)
        self.listing_error = None

    def routes(self):
        if self.listing_error:
            return {"users/octo/repos": self.listing_error}
        listing = [_repo(name) for name in self.repos]
        return {"users/octo/repos": listing, "user/repos": listing}

    def collect(self, ctx):
        for repo, message, check in self.errors:
            ctx.error("ci", repo, message, check)
        return [
            Finding("ci", r.name, "red:ci.yml", "high", "CI is red", url="https://github.com/x")
            for r in ctx.repos
            if r.name in self.red
        ]


@pytest.fixture
def muster(tmp_path, monkeypatch):
    """Run the CLI against a fake fleet. Returns (run, world, state_dir)."""
    from muster import cli

    world = _World()
    module = types.ModuleType("fake_ci")
    module.collect = world.collect
    monkeypatch.setitem(sys.modules, "fake_ci", module)
    monkeypatch.setitem(collectors.REGISTRY, "ci", "fake_ci")
    monkeypatch.setattr(cli, "GhCli", lambda owner: FakeGH(owner, routes=world.routes()))
    _Clock.ticks = 0
    monkeypatch.setattr(cli, "datetime", _Clock)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MUSTER_STATE_DIR", raising=False)
    monkeypatch.delenv("MUSTER_CONFIG", raising=False)
    (tmp_path / "muster.yaml").write_text("owner: octo\ncollectors: [ci]\n")

    def run(*argv):
        return cli.main(list(argv))

    return run, world, tmp_path / "state"


def _latest(state_dir):
    return (state_dir / "latest.md").read_text()


def test_run_writes_the_brief_and_a_second_run_has_no_news(muster, capsys):
    run, _world, state = muster
    assert run("run", "--no-agent") == 0
    assert "Baseline: open findings (1)" in _latest(state)
    assert (state / "briefs" / "2026-06-01.md").exists() and (state / "latest.html").exists()
    assert run("run", "--no-agent") == 0
    out = capsys.readouterr().out
    assert "0 new, 0 resolved, 1 still open, 0 unread" in out
    assert "## Still open (1)" in _latest(state)


def test_a_crash_between_record_and_brief_does_not_lose_the_news(muster, monkeypatch, capsys):
    from muster import cli

    run, world, state = muster
    world.red = set()
    assert run("run", "--no-agent") == 0
    world.red = {"widget"}
    real = cli._triage

    def dies(*args, **kwargs):
        raise RuntimeError("the machine went away")

    monkeypatch.setattr(cli, "_triage", dies)
    with pytest.raises(RuntimeError):
        run("run", "--no-agent")
    monkeypatch.setattr(cli, "_triage", real)
    capsys.readouterr()
    # The retry still reports the finding as new, with its true first-seen time.
    assert run("run", "--no-agent") == 0
    assert "1 new, 0 resolved, 0 still open" in capsys.readouterr().out
    text = _latest(state)
    assert "## New since last night (1)" in text and "1 new finding" in text
    # Once that brief exists, the next run is back to normal.
    assert run("run", "--no-agent") == 0
    assert "0 new, 0 resolved, 1 still open" in capsys.readouterr().out


def test_report_rebuilds_the_brief_of_a_run_that_never_got_one(muster, monkeypatch, capsys):
    from muster import cli

    run, world, state = muster
    world.red = set()
    assert run("run", "--no-agent") == 0
    world.red = {"widget"}
    monkeypatch.setattr(cli, "_triage", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    with pytest.raises(RuntimeError):
        run("run", "--no-agent")
    monkeypatch.undo()
    monkeypatch.chdir(state.parent)
    assert "Still open" not in _latest(state) and "New since" not in _latest(state)
    assert cli.main(["report"]) == 0
    text = _latest(state)
    assert "## New since last night (1)" in text
    assert "interrupted before its brief was written" in text


def test_a_triage_failure_is_never_fatal(muster, monkeypatch, capsys):
    from muster import triage

    run, _world, state = muster

    def boom(*args, **kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(triage, "run_triage", boom)
    assert run("run") == 0
    text = _latest(state)
    assert "Baseline: open findings (1)" in text
    assert "Triage failed (RuntimeError: disk full); this is the deterministic brief." in text


def test_a_render_failure_leaves_brief_json_and_report_recovers(muster, monkeypatch, capsys):
    import json

    from muster import cli, report

    run, world, state = muster
    world.red = set()
    assert run("run", "--no-agent") == 0
    world.red = {"widget"}

    def boom(*args, **kwargs):
        raise RuntimeError("template exploded")

    monkeypatch.setattr(report, "render_markdown", boom)
    assert run("run", "--no-agent") == 1
    assert "rendering failed (RuntimeError: template exploded)" in capsys.readouterr().err
    brief = json.loads((state / "brief.json").read_text())
    facts = json.loads((state / "facts.json").read_text())
    assert brief["generated_at"] == facts["generated_at"]
    monkeypatch.undo()
    monkeypatch.chdir(state.parent)
    assert cli.main(["report"]) == 0
    assert "## New since last night (1)" in _latest(state)


def test_run_exits_3_when_a_collector_failed_for_the_whole_fleet(muster, capsys):
    run, world, state = muster
    world.errors = [(None, "collector crashed", None)]
    assert run("run", "--no-agent") == 3
    captured = capsys.readouterr()
    assert "the brief is incomplete: could not check any repo: ci" in captured.err
    assert "Could not check" in _latest(state)  # the brief is still written


def test_run_exits_3_when_nothing_could_be_read_and_counts_the_unread(muster, capsys):
    run, world, _state = muster
    assert run("run", "--no-agent") == 0
    world.red = set()
    world.errors = [(name, "API rate limit exceeded (HTTP 403)", None) for name in world.repos]
    assert run("run", "--no-agent") == 3
    captured = capsys.readouterr()
    assert "0 new, 0 resolved, 0 still open, 1 unread" in captured.out
    assert "nothing could be read" in captured.err


def test_run_exits_0_when_only_some_repos_or_one_check_could_not_be_read(muster):
    run, world, _state = muster
    world.errors = [("widget", "HTTP 502", None), (None, "HTTP 403", "flaky")]
    assert run("run", "--no-agent") == 0


def test_a_partial_run_leaves_the_main_outputs_alone(muster, capsys):
    run, world, state = muster
    assert run("run", "--no-agent") == 0
    main = ("facts.json", "brief.json", "latest.md", "latest.html", "briefs/2026-06-01.md")
    before = {name: (state / name).read_bytes() for name in main}
    world.red = {"gadget", "widget"}
    assert run("run", "--no-agent", "--repo", "gadget") == 0
    assert run("run", "--no-agent", "--only", "ci") == 0
    assert {name: (state / name).read_bytes() for name in main} == before
    for name in ("facts.json", "brief.json", "latest.md", "latest.html", "state.db"):
        assert (state / "partial" / name).exists()
    assert not (state / "partial" / "briefs").exists()
    assert "Partial run (--only ci)" in (state / "partial" / "latest.md").read_text()
    # History is untouched too: the next full run sees gadget's finding as new.
    capsys.readouterr()
    assert run("run", "--no-agent") == 0
    assert "1 new, 0 resolved, 1 still open" in capsys.readouterr().out
    assert run("report") == 0


def test_collect_does_not_touch_the_last_runs_facts(muster):
    run, _world, state = muster
    assert run("run", "--no-agent") == 0
    before = (state / "facts.json").read_bytes()
    assert run("collect") == 0
    assert (state / "facts.json").read_bytes() == before
    assert (state / "collect" / "facts.json").exists()
    assert run("report") == 0


def test_report_refuses_facts_that_are_not_the_latest_run(muster, capsys):
    import json

    run, _world, state = muster
    assert run("report") == 1
    assert run("run", "--no-agent") == 0
    before = _latest(state)
    stale = json.loads((state / "facts.json").read_text())
    stale["generated_at"] = "2026-05-01T00:00:00+00:00"
    (state / "facts.json").write_text(json.dumps(stale))
    capsys.readouterr()
    assert run("report") == 1
    assert "would mix two runs" in capsys.readouterr().err
    assert _latest(state) == before


def test_naming_a_repo_outside_the_fleet_is_an_error_not_an_all_clear(muster, capsys):
    run, _world, state = muster
    assert run("run", "--no-agent", "--repo", "nope") == 2
    assert "not in the fleet: nope" in capsys.readouterr().err
    assert not state.exists()


def test_a_failed_repo_listing_fails_the_run_and_records_nothing(muster, capsys):
    run, world, state = muster
    assert run("run", "--no-agent") == 0
    world.listing_error = GHError("gh timed out after 60.0s")
    before = _latest(state)
    assert run("run", "--no-agent") == 2
    assert "could not list octo's repos" in capsys.readouterr().err
    assert _latest(state) == before
    world.listing_error = None
    world.repos = []
    assert run("run", "--no-agent") == 2
    assert "no repos to check" in capsys.readouterr().err


def test_a_repo_leaving_the_fleet_is_not_reported_as_fixed(muster, capsys):
    run, world, state = muster
    assert run("run", "--no-agent") == 0
    world.repos = ["gadget"]
    capsys.readouterr()
    assert run("run", "--no-agent") == 0
    assert "0 resolved" in capsys.readouterr().out
    text = _latest(state)
    assert "## Left the fleet (1)" in text and "Resolved since last night" not in text


def test_state_refusals_exit_2_with_a_clear_message(muster, monkeypatch, capsys):
    import sqlite3

    run, _world, state = muster
    assert run("run", "--no-agent") == 0
    _Clock.ticks = -30  # the clock went backwards
    capsys.readouterr()
    assert run("run", "--no-agent") == 2
    assert "earlier than the latest recorded run" in capsys.readouterr().err

    _Clock.ticks = 10
    other = sqlite3.connect(state / "state.db", isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    import muster.state as state_module

    original = state_module.State.__init__

    def impatient(self, path):
        original(self, path)
        self._db.execute("PRAGMA busy_timeout=50")

    monkeypatch.setattr(state_module.State, "__init__", impatient)
    try:
        assert run("run", "--no-agent") == 2
    finally:
        other.execute("ROLLBACK")
        other.close()
    assert "another muster run is in progress" in capsys.readouterr().err


def test_file_yes_exits_1_when_a_create_fails(muster, monkeypatch, capsys):
    import json

    from muster import issues
    from muster.triage import Brief, ProposedIssue

    run, _world, state = muster
    proposed = [
        ProposedIssue("widget", "Prompt: fix ci", "body", ["ci:widget:red:ci.yml"]),
        ProposedIssue("gadget", "Prompt: fix ci too", "body", ["ci:gadget:red:ci.yml"]),
    ]
    state.mkdir()
    (state / "brief.json").write_text(json.dumps(Brief("agent", "h", "s", [], proposed, []).to_dict()))
    monkeypatch.setattr(issues, "plan_issues", lambda brief, gh, repos=None, **options: [
        issues.PlannedIssue(p.repo, p.title, "body\n\n<!-- muster:abc -->", "<!-- muster:abc -->", None)
        for p in brief.proposed_issues
    ])
    outcomes = iter([(0, "https://github.com/octo/widget/issues/7\n"), (1, "")])

    def fake_run(cmd, **kwargs):
        code, out = next(outcomes)
        return types.SimpleNamespace(returncode=code, stdout=out, stderr="GraphQL: nope")

    monkeypatch.setattr(issues.subprocess, "run", fake_run)
    real = issues.file_issues
    monkeypatch.setattr(
        issues, "file_issues", lambda planned, owner, yes: real(planned, owner, yes=yes, runner=fake_run)
    )
    assert run("file") == 0  # a dry run creates nothing and is not a failure
    out = capsys.readouterr().out
    digest = out.split("--yes --plan ")[1].split()[0]
    assert f"plan {digest}: 2 to create" in out
    assert run("file", "--yes", "--plan", digest) == 1
    assert "created 1 of 2 issues" in capsys.readouterr().err


def test_rate_limit_errors_lose_their_per_request_tail(monkeypatch):
    stderr = (
        "gh: API rate limit exceeded for user ID 12345. If you reach out to GitHub Support for"
        " help, please include the request ID AB12:34 and timestamp 2026-06-01 12:00:00 UTC."
        " For more, see the docs. (HTTP 403)\n"
    )
    monkeypatch.setattr(subprocess, "run", _Recorder(returncode=1, stderr=stderr))
    with pytest.raises(GHError) as info:
        GhCli("octo").get("repos/octo/widget")
    assert str(info.value) == "gh: API rate limit exceeded (HTTP 403)"
    assert info.value.status == 403 and is_rate_limit(info.value)
