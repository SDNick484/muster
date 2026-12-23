"""When the agent runs, and what a quiet night shows instead."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from test_core import muster  # noqa: F401 - the CLI fixture

from muster import gate
from muster.config import Config, ConfigError, load_config
from muster.models import CollectorError, Facts, Finding, Repo
from muster.state import State
from muster.triage import Brief, BriefItem, ProposedIssue

START = datetime(2026, 6, 1, 11, 17, tzinfo=UTC)


def ci(repo="widget", severity="high", key="red:ci.yml"):
    return Finding("ci", repo, key, severity, f"CI is red in {repo}")


def advisory(number, severity="high", package="pillow"):
    return Finding(
        "vulns",
        "widget",
        f"PyPI/{package}/GHSA-{number}",
        severity,
        f"{package} advisory {number}",
        evidence={"group": f"PyPI/{package}", "package": package, "advisory": f"GHSA-{number}"},
    )


def agent_brief(*findings, notes=()):
    return Brief(
        mode="agent",
        headline="Fix it.",
        summary="Words.",
        items=[BriefItem(f"Item {f.id}", f.severity, [f.id], "why", "how") for f in findings],
        proposed_issues=[
            ProposedIssue(f.repo, f"Prompt: {f.id}", "body", [f.id, "ci:gone:red:x"])
            for f in findings
        ],
        notes=list(notes),
        model="m",
        cost_usd=0.35,
    )


class Nights:
    """Consecutive nights over a real state database."""

    def __init__(self, path):
        self.state = State(path)
        self.config = Config(owner="octo")
        self.last = None

    def night(self, day, *findings, errors=()):
        facts = Facts(
            generated_at=(START + timedelta(days=day)).isoformat(timespec="seconds"),
            owner="octo",
            repos=[Repo(name="gadget"), Repo(name="widget")],
            findings=list(findings),
            errors=list(errors),
            collectors_run=["ci", "vulns"],
        )
        return facts, self.state.record_run(facts)

    def agent(self, day, *findings, notes=()):
        facts, diff = self.night(day, *findings)
        self.last = gate.remember(facts, diff, agent_brief(*findings, notes=notes))

    def decide(self, day, *findings, spent=0.0, force=False, errors=()):
        facts, diff = self.night(day, *findings, errors=errors)
        return gate.decide(facts, diff, self.config, self.last, spent, force=force)


@pytest.fixture
def nights(tmp_path):
    n = Nights(tmp_path / "state.db")
    yield n
    n.state.close()


# -- the decision -------------------------------------------------------------


def test_the_first_run_uses_the_agent(nights):
    assert nights.decide(0, ci()).what == gate.RUN


def test_an_unchanged_night_does_not(nights):
    nights.agent(0, ci())
    assert nights.decide(1, ci()).what == gate.CARRY


def test_a_fix_alone_does_not(nights):
    nights.agent(0, ci(), ci("gadget"))
    assert nights.decide(1, ci()).what == gate.CARRY


@pytest.mark.parametrize(
    ("severity", "what"), [("info", gate.CARRY), ("low", gate.CARRY), ("medium", gate.RUN)]
)
def test_only_news_at_the_threshold_wakes_it(nights, severity, what):
    nights.agent(0, ci())
    decision = nights.decide(1, ci(), ci("gadget", severity))
    assert decision.what == what
    assert (what == gate.RUN) is ("CI is red in gadget" in decision.reason)


def test_getting_worse_is_news(nights):
    nights.agent(0, ci(severity="medium"))
    assert nights.decide(1, ci(severity="high")).what == gate.RUN


def test_going_away_and_coming_back_is_news(nights):
    nights.agent(0, ci(), ci("gadget"))
    assert nights.decide(1, ci("gadget")).what == gate.CARRY
    assert nights.decide(2, ci("gadget"), ci()).what == gate.RUN


def test_one_more_advisory_for_a_covered_package_is_not_news_unless_worse(nights):
    nights.agent(0, advisory(1))
    assert nights.decide(1, advisory(1), advisory(2)).what == gate.CARRY
    assert nights.decide(2, advisory(1), advisory(2), advisory(3, "critical")).what == gate.RUN


def test_news_the_agent_never_covered_is_still_news_later(nights):
    nights.agent(0, ci())
    assert nights.decide(1, ci(), ci("gadget")).what == gate.RUN
    # The attempt failed, so nothing new was remembered. By now it "persists".
    assert nights.decide(2, ci(), ci("gadget")).what == gate.RUN


def test_an_unread_night_is_not_news_when_it_reads_again(nights):
    nights.night(0, ci())
    error = CollectorError("ci", "widget", "403")
    facts, diff = nights.night(1, ci("gadget"), errors=[error])
    nights.last = gate.remember(facts, diff, agent_brief(ci("gadget")))
    assert nights.decide(2, ci("gadget"), ci()).what == gate.CARRY


def test_it_refreshes_after_a_week_of_calendar_days(nights):
    nights.agent(0, ci())
    assert nights.decide(6, ci()).what == gate.CARRY
    # Started an hour earlier than the first time: still the seventh day.
    assert nights.decide(7 - 1 / 24, ci()).what == gate.RUN
    nights.config.agent_refresh_days = 0
    assert nights.decide(400, ci()).what == gate.CARRY


def test_force_runs_it_on_a_quiet_night(nights):
    nights.agent(0, ci())
    assert nights.decide(1, ci(), force=True).what == gate.RUN


# -- the budget ---------------------------------------------------------------


@pytest.mark.parametrize(("spent", "what"), [(98.5, gate.RUN), (98.51, gate.SKIP)])
def test_no_run_starts_that_could_pass_the_monthly_budget(nights, spent, what):
    assert nights.decide(0, ci(), spent=spent).what == what


def test_the_budget_beats_force_and_a_due_refresh_but_the_old_brief_still_shows(nights):
    nights.agent(0, ci())
    assert nights.decide(1, ci(), spent=100, force=True).what == gate.CARRY
    assert nights.decide(9, ci(), spent=100).what == gate.CARRY
    # With real news the old brief would mislead.
    assert nights.decide(10, ci(), ci("gadget"), spent=100).what == gate.SKIP


def test_a_budget_of_zero_is_no_cap(nights):
    nights.config.monthly_budget_usd = 0
    assert nights.decide(0, ci(), spent=1e6).what == gate.RUN


def test_an_unpriced_attempt_counts_as_a_whole_run_against_the_cap(nights):
    for at, kind, cost in (
        ("2026-05-31T23:59:00+00:00", "triage", 50.0),
        ("2026-06-01T11:00:00+00:00", "triage", 0.25),
        ("2026-06-02T11:00:00+00:00", "triage-unpriced", 0.0),
    ):
        nights.state.record_spend(
            at=at, kind=kind, model="m", cost_usd=cost, input_tokens=0, output_tokens=0, turns=0
        )
    assert nights.state.committed_usd(START, 1.5) == pytest.approx(1.75)


# -- the carried brief --------------------------------------------------------


def test_carry_keeps_what_is_open_and_drops_what_is_closed(nights):
    nights.agent(0, ci(), ci("gadget"), notes=["I did not read the log."])
    facts, diff = nights.night(1, ci("gadget"))
    brief = gate.carry(facts, diff, nights.last, nights.config)
    assert brief.mode == "carried" and brief.cost_usd is None
    assert [i.finding_ids for i in brief.items] == [["ci:gadget:red:ci.yml"]]
    # The ids of a drafted issue identify it on GitHub, so they stay whole.
    assert [i.finding_ids for i in brief.proposed_issues] == [
        ["ci:gadget:red:ci.yml", "ci:gone:red:x"]
    ]
    assert "2026-06-01" in brief.headline and "1 of the 2 items" in brief.headline
    assert "From 2026-06-01: I did not read the log." in brief.notes


def test_carry_says_when_something_could_not_be_checked(nights):
    nights.agent(0, ci())
    facts, diff = nights.night(1, errors=[CollectorError("ci", "widget", "403")])
    brief = gate.carry(facts, diff, nights.last, nights.config)
    assert "not everything could be checked" in brief.headline
    assert len(brief.items) == 1  # unread is open, not fixed
    assert any("could not read widget" in note for note in brief.notes)


def test_last_nights_errors_are_not_repeated_as_tonights(nights):
    facts, diff = nights.night(0, ci(), errors=[CollectorError("vulns", "widget", "timeout")])
    from muster.triage import _error_notes

    brief = agent_brief(ci(), notes=["Mine.", *_error_notes(facts)])
    assert gate.remember(facts, diff, brief).brief["notes"] == ["Mine."]


def test_with_everything_closed_the_brief_is_the_deterministic_one(nights):
    nights.agent(0, ci())
    facts, diff = nights.night(1, ci("gadget", "low"))
    brief = gate.carry(facts, diff, nights.last, nights.config)
    assert brief.mode == "deterministic"
    assert any("Everything in that brief has been closed" in note for note in brief.notes)


# -- through the command line -------------------------------------------------


@pytest.fixture
def agent(monkeypatch):
    """A stand-in for the paid session. Returns the list of runs it made."""
    from muster import triage

    runs = []

    def fake(facts, diff, config, gh, **kwargs):
        runs.append(facts.generated_at)
        return agent_brief(*facts.findings)

    monkeypatch.setattr(triage, "run_agent", fake)
    return runs


def test_quiet_nights_cost_nothing_and_news_brings_the_agent_back(muster, agent, capsys):  # noqa: F811
    run, world, state = muster
    assert run("run") == 0 and len(agent) == 1
    assert run("run") == 0 and len(agent) == 1
    text = (state / "latest.md").read_text()
    assert "Nothing new needs attention since 2026-06-01" in text
    assert "Item ci:widget:red:ci.yml" in text
    assert "the agent was not needed and cost nothing" in text
    assert "Quiet night" in text
    assert "quiet night" in (state / "latest.html").read_text()
    assert json.loads((state / "brief.json").read_text())["mode"] == "carried"
    assert run("report") == 0
    assert "Quiet night" in (state / "latest.md").read_text()
    world.red.add("gadget")
    assert run("run") == 0 and len(agent) == 2
    assert run("run", "--agent") == 0 and len(agent) == 3
    capsys.readouterr()
    assert run("spend") == 0
    assert "$1.05 of $100.00 over 3 runs" in capsys.readouterr().out


def test_no_agent_leaves_the_remembered_brief_alone(muster, agent):  # noqa: F811
    run, _world, state = muster
    run("run")
    run("run", "--no-agent")
    assert json.loads((state / "brief.json").read_text())["mode"] == "deterministic"
    run("run")
    assert len(agent) == 1
    assert json.loads((state / "brief.json").read_text())["mode"] == "carried"


def test_a_partial_run_asks_the_agent_but_respects_the_month(muster, agent, tmp_path):  # noqa: F811
    run, _world, state = muster
    run("run")
    assert run("run", "--repo", "widget") == 0 and len(agent) == 2
    config = tmp_path / "muster.yaml"
    config.write_text(config.read_text() + "monthly_budget_usd: 2.0\n")
    assert run("run", "--repo", "widget") == 0 and len(agent) == 2
    assert "The agent did not run: $0.70 of the $2.00" in (
        state / "partial" / "latest.md"
    ).read_text().replace("\\", "")


def test_a_carry_that_fails_costs_nothing(muster, agent, monkeypatch):  # noqa: F811
    run, _world, state = muster
    run("run")
    monkeypatch.setattr(gate, "carry", lambda *a: 1 / 0)
    assert run("run") == 0 and len(agent) == 1
    assert "last brief could not be used" in (state / "latest.md").read_text()


def test_an_unreadable_record_is_replaced(muster, agent, capsys):  # noqa: F811
    run, _world, state = muster
    run("run")
    history = State(state / "state.db")
    history._db.execute("UPDATE agent_brief SET covered = 'nope'")
    history.close()
    assert run("run") == 0 and len(agent) == 2
    assert "could not read the last agent brief" in capsys.readouterr().err
    assert run("run") == 0 and len(agent) == 2


def test_a_severity_that_does_not_exist_is_a_config_error(tmp_path):
    path = tmp_path / "muster.yaml"
    path.write_text("owner: octo\nagent_min_severity: urgent\n")
    with pytest.raises(ConfigError, match="agent_min_severity"):
        load_config(path)
