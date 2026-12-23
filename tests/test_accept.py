"""Accept rules: what they hold back, and what they must never hide."""

from __future__ import annotations

from datetime import date

import pytest
from test_core import muster  # noqa: F401 - the CLI fixture

from muster.accept import Rule, RuleError, apply, parse_rules
from muster.config import ALL_COLLECTORS, ConfigError, load_config
from muster.models import CollectorError, Facts, Finding, Repo
from muster.state import Diff

NOW = "2026-06-10T11:00:00+00:00"


def finding(repo="widget", severity="medium", collector="settings", key="no-branch-protection"):
    return Finding(collector, repo, key, severity, f"{key} in {repo}")


def tonight(*new, persisting=(), unread=(), resolved=(), errors=()):
    findings = [*new, *persisting]
    facts = Facts(NOW, "octo", [Repo("gadget"), Repo("widget")], findings, list(errors), ["settings"])
    diff = Diff(
        new=list(new), persisting=list(persisting), unread=list(unread), resolved=list(resolved)
    )
    diff.first_seen = {f.id: NOW for f in [*findings, *unread, *resolved]}
    return facts, diff


ALL = Rule("settings:*:no-branch-protection", "Solo repos")


# -- matching -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("match", "hit"),
    [
        ("settings:widget:no-branch-protection", True),
        ("settings:*:no-branch-protection", True),
        ("settings:widget:*", True),
        ("settings:w?dget:no-*", True),
        ("settings:gadget:*", False),
        ("settings:widget:no-branch", False),
        ("SETTINGS:widget:*", False),
        ("settings:widge[t]:*", False),
        ("settings:widget:no.branch.protection", False),
    ],
)
def test_match_is_the_whole_id_with_only_two_wildcards(match, hit):
    assert Rule(match, "r").matches(finding()) is hit


# -- what apply does ----------------------------------------------------------


def test_accepted_findings_leave_every_open_list_and_are_counted():
    facts, diff = tonight(
        finding(), persisting=[finding("gadget")], unread=[finding("gizmo")], resolved=[finding("old")]
    )
    shown, seen, notes = apply(facts, diff, [ALL])
    assert (shown.findings, seen.new, seen.persisting, seen.unread) == ([], [], [], [])
    assert [f.repo for f in seen.resolved] == ["old"]
    (row,) = seen.accepted
    assert (row.count, row.worst, row.repos) == (3, "medium", 3)
    assert notes == []
    # What gets recorded is untouched.
    assert len(facts.findings) == 2 and len(diff.new) == 1 and diff.accepted == []


def test_no_rules_change_nothing():
    facts, diff = tonight(finding())
    assert apply(facts, diff, []) == (facts, diff, [])


@pytest.mark.parametrize(
    ("severity", "up_to", "shown"),
    [
        ("high", "high", False),
        ("critical", "high", True),
        ("critical", "critical", False),
        ("medium", "low", True),
    ],
)
def test_worse_than_the_rule_allows_is_shown_with_a_note(severity, up_to, shown):
    facts, diff = tonight(finding(severity=severity))
    got, _, notes = apply(facts, diff, [Rule(ALL.match, "r", up_to=up_to)])
    assert bool(got.findings) is shown
    assert any("shown anyway" in note for note in notes) is shown


@pytest.mark.parametrize(
    ("until", "held"), [(date(2026, 6, 11), True), (date(2026, 6, 10), False), (date(2026, 1, 1), False)]
)
def test_a_snooze_ends_on_its_day_and_says_so(until, held):
    facts, diff = tonight(finding())
    got, _, notes = apply(facts, diff, [Rule(ALL.match, "r", until)])
    assert bool(got.findings) is not held
    assert any(f"ended on {until}" in note for note in notes) is not held


def test_a_rule_that_matches_nothing_is_reported_unless_its_collector_had_errors():
    facts, diff = tonight()
    assert "can be removed" in apply(facts, diff, [ALL])[2][0]
    facts, diff = tonight(errors=[CollectorError("settings", "widget", "403")])
    assert apply(facts, diff, [ALL])[2] == []


def test_one_package_counts_once():
    group = {"group": "PyPI/pillow"}
    pair = [
        Finding("vulns", "widget", f"PyPI/pillow/G-{n}", "high", "t", evidence=group) for n in (1, 2)
    ]
    facts, diff = tonight(*pair)
    _, seen, _ = apply(facts, diff, [Rule("vulns:widget:PyPI/pillow/*", "r")])
    assert seen.accepted[0].count == 1


# -- the config ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("entry", "says"),
    [
        ("settings:*:x", "must have"),
        ({"match": "*", "reason": "r"}, "collector:repo:key"),
        ({"match": "*:*:*", "reason": "r"}, "must start with one of"),
        ({"match": "s*:widget:x", "reason": "r"}, "must start with one of"),
        ({"match": "settings:*:x"}, "a reason is required"),
        ({"match": "settings:*:x", "reason": " "}, "a reason is required"),
        ({"match": "settings:*:x", "reason": "r", "until": "soon"}, "until must be a date"),
        ({"match": "settings:*:x", "reason": "r", "up_to": "bad"}, "up_to must be one of"),
        ({"match": "settings:*:x", "reason": "r", "untill": None}, "unknown keys: untill"),
    ],
)
def test_a_bad_rule_is_refused_and_named(entry, says):
    good = {"match": "settings:*:x", "reason": "r"}
    with pytest.raises(RuleError, match="accept entry 2") as caught:
        parse_rules([good, entry], ALL_COLLECTORS)
    assert says in str(caught.value)


def test_a_bad_rule_stops_the_run_at_load(tmp_path):
    path = tmp_path / "muster.yaml"
    path.write_text("owner: octo\naccept:\n  - match: 'ci:*:x'\n")
    with pytest.raises(ConfigError, match="reason is required"):
        load_config(path)


def test_the_example_rules_are_valid(tmp_path):
    from pathlib import Path

    text = (Path(__file__).parent.parent / "config.example.yaml").read_text()
    text = text.replace("accept: []", "accept:")
    lines = [line[1:] if line.startswith(("#  - ", "#    ")) else line for line in text.splitlines()]
    path = tmp_path / "muster.yaml"
    path.write_text("\n".join(lines))
    rules = load_config(path).accept_rules()
    assert [r.up_to for r in rules] == ["high", "medium"] and rules[1].until == date(2027, 3, 1)


# -- through the command line -------------------------------------------------


RULE = "accept:\n  - match: 'ci:{}:red:*'\n    reason: Known, and <b>fine</b>\n"


def test_accepting_hides_a_finding_without_rewriting_history(muster, tmp_path, capsys):  # noqa: F811
    run, world, state = muster
    world.red.add("gadget")
    config = tmp_path / "muster.yaml"
    plain = config.read_text()
    run("run", "--no-agent")
    config.write_text(plain + RULE.format("widget"))
    capsys.readouterr()
    assert run("run", "--no-agent") == 0
    out = capsys.readouterr().out
    assert "0 new, 0 resolved, 1 still open" in out and "1 accepted and not shown" in out
    text = (state / "latest.md").read_text()
    assert "## Accepted (1)" in text and "**1 accepted**" in text
    (line,) = [x for x in text.splitlines() if "nothing open that is not accepted" in x]
    assert line.endswith(": widget") and "nothing found" not in text
    page = (state / "latest.html").read_text()
    assert 'id="accepted"' in page and "&lt;b&gt;fine" in page and "<b>fine" not in page
    # Taken back: still open, as old as it ever was, not new and not resolved.
    config.write_text(plain)
    capsys.readouterr()
    run("run", "--no-agent")
    assert "0 new, 0 resolved, 2 still open" in capsys.readouterr().out


def test_report_applies_a_new_rule_to_the_last_run(muster, tmp_path):  # noqa: F811
    run, _world, state = muster
    run("run", "--no-agent")
    assert "## Do first" in (state / "latest.md").read_text()
    config = tmp_path / "muster.yaml"
    config.write_text(config.read_text() + RULE.format("*"))
    assert run("report") == 0
    text = (state / "latest.md").read_text()
    assert "## Accepted (1)" in text and "## Do first" not in text


def test_what_is_accepted_does_not_wake_the_agent_until_it_is_not(muster, tmp_path, monkeypatch):  # noqa: F811
    from muster import triage
    from muster.triage import Brief, BriefItem

    seen = []

    def fake(facts, diff, config, gh, **kwargs):
        seen.append(sorted(f.repo for f in facts.findings))
        items = [BriefItem("t", "high", [f.id], "a", "b") for f in facts.findings]
        return Brief("agent", "h", "s", items, [], [])

    monkeypatch.setattr(triage, "run_agent", fake)
    run, world, _state = muster
    config = tmp_path / "muster.yaml"
    plain = config.read_text()
    config.write_text(plain + RULE.format("gadget"))
    run("run")
    world.red.add("gadget")
    run("run")
    assert seen == [["widget"]]
    config.write_text(plain)
    run("run")
    assert seen == [["widget"], ["gadget", "widget"]]


def test_list_prints_ids_and_marks_what_is_accepted(muster, tmp_path, capsys):  # noqa: F811
    run, world, _state = muster
    assert run("list") == 1
    world.red.add("gadget")
    run("run", "--no-agent")
    config = tmp_path / "muster.yaml"
    config.write_text(config.read_text() + RULE.format("widget"))
    capsys.readouterr()
    assert run("list") == 0
    lines = capsys.readouterr().out.splitlines()
    assert [line.split()[1] for line in lines] == ["ci:gadget:red:ci.yml", "ci:widget:red:ci.yml"]
    assert [line.endswith("[accepted]") for line in lines] == [False, True]
    run("list", "ci:g*")
    assert len(capsys.readouterr().out.splitlines()) == 1
