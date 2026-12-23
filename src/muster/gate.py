"""Whether tonight is worth an agent run, and what to show when it is not.

The agent is the only part of a run that costs money, and most nights nothing
has happened that it has not already explained. So a full run asks `decide`
first. The agent runs when

- there is no earlier agent brief to fall back on,
- something is news: a unit (see muster.models.units) at or above
  `agent_min_severity` that the last agent brief did not cover, that is worse
  now than it was then, or that went away and came back since, or
- the last agent brief is `agent_refresh_days` old,

and never when it could take the month past `monthly_budget_usd`.

On a quiet night `carry` brings the last agent brief forward, without the
items whose findings are all closed. News is judged by unit so that a 44th
advisory against a package already in the brief is not a reason to pay again.

News is measured against the last agent brief, not against last night. If the
agent fails or the budget is spent, the news is still news the next night.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from muster.config import Config
from muster.models import Facts, Finding, severity_rank, unit_key, unit_severity, unit_title, units
from muster.state import Diff
from muster.triage import Brief, _error_notes, _unread_note, deterministic_brief

RUN, CARRY, SKIP = "run", "carry", "skip"


@dataclass
class AgentBrief:
    """The last brief the agent wrote, and what was open when it did."""

    at: str  # generated_at of its run
    covered: dict[str, str]  # unit id -> severity
    brief: dict[str, Any]


@dataclass
class Decision:
    what: str  # RUN, CARRY the last agent brief, or SKIP to the deterministic one
    reason: str


def _unit_id(unit: list[Finding]) -> str:
    return ":".join(unit_key(unit[0]))


def remember(facts: Facts, diff: Diff, brief: Brief) -> AgentBrief:
    """What to store after an agent run. Findings that could not be re-checked
    count as covered: reading them again tomorrow is not news."""
    data = brief.to_dict()
    tonight = {*_error_notes(facts), _unread_note(diff)}
    data["notes"] = [note for note in brief.notes if note not in tonight]
    covered = {_unit_id(u): unit_severity(u) for u in units([*facts.findings, *diff.unread])}
    return AgentBrief(at=facts.generated_at, covered=covered, brief=data)


def news(facts: Facts, diff: Diff, last: AgentBrief, min_severity: str) -> list[list[Finding]]:
    """Units the last agent brief does not account for, worst first."""
    since = datetime.fromisoformat(last.at)
    found = []
    for unit in units(facts.findings):
        severity = unit_severity(unit)
        if severity_rank(severity) < severity_rank(min_severity):
            continue
        then = last.covered.get(_unit_id(unit))
        if (
            then is None
            or severity_rank(severity) > severity_rank(then)
            or all(datetime.fromisoformat(diff.first_seen[f.id]) > since for f in unit)
        ):
            found.append(unit)
    return sorted(found, key=lambda unit: -severity_rank(unit_severity(unit)))


def over_budget(config: Config, spent_usd: float) -> str | None:
    """Why the month's budget rules out an agent run, if it does. The run has
    to fit whole: one cut short by a smaller cap costs money for nothing."""
    budget = config.monthly_budget_usd
    if budget <= 0 or spent_usd + config.run_budget_usd <= budget:
        return None
    return (
        f"${spent_usd:.2f} of the ${budget:.2f} monthly budget is used, and a run may cost up to"
        f" ${config.run_budget_usd:.2f}"
    )


def decide(
    facts: Facts,
    diff: Diff,
    config: Config,
    last: AgentBrief | None,
    spent_usd: float,
    *,
    force: bool = False,
) -> Decision:
    if last is None:
        wanted = "there is no earlier agent brief"
    elif force:
        wanted = "--agent was given"
    elif fresh := news(facts, diff, last, config.agent_min_severity):
        more = f", and {len(fresh) - 1} more" if len(fresh) > 1 else ""
        wanted = f"new since the last agent brief: {unit_title(fresh[0])} in {fresh[0][0].repo}{more}"
    else:
        # Whole days on the calendar, so a job that starts a few minutes
        # earlier than last week still counts as a week later.
        then, now = (datetime.fromisoformat(t).date() for t in (last.at, facts.generated_at))
        age = (now - then).days
        if config.agent_refresh_days <= 0 or age < config.agent_refresh_days:
            return Decision(CARRY, "nothing new")
        wanted = f"the last agent brief is {age} days old"
    blocked = over_budget(config, spent_usd)
    if blocked is None:
        return Decision(RUN, wanted)
    if last is not None and not news(facts, diff, last, config.agent_min_severity):
        return Decision(CARRY, blocked)
    return Decision(SKIP, blocked)


def _open(finding_ids: Iterable[str], open_ids: set[str]) -> bool:
    return any(finding_id in open_ids for finding_id in finding_ids)


def carry(facts: Facts, diff: Diff, last: AgentBrief, config: Config) -> Brief:
    """The last agent brief, brought up to tonight. Its words are not edited:
    items and drafted issues whose findings are all closed are dropped, and
    the rest are shown as written, with the date they were written on."""
    base = deterministic_brief(facts, diff)
    old = Brief.from_dict(last.brief)
    open_ids = {f.id for f in [*facts.findings, *diff.unread]}
    items = [item for item in old.items if _open(item.finding_ids, open_ids)]
    day = last.at[:10]
    quiet = (
        f"The agent did not run: nothing at {config.agent_min_severity} severity or above is new"
        f" since its brief of {day}."
    )
    if not items:
        base.notes.insert(1, quiet + " Everything in that brief has been closed since.")
        return base
    headline = f"Nothing new needs attention since {day}"
    if len(items) == len(old.items):
        headline += f"; everything in that day's brief is still open, first: {items[0].title}"
    else:
        headline += (
            f"; {len(items)} of the {len(old.items)} items in that day's brief are still open,"
            f" first: {items[0].title}"
        )
    if facts.errors or diff.unread:
        headline += " (not everything could be checked)"
    return Brief(
        mode="carried",
        headline=headline.rstrip(".") + ".",
        summary=base.summary,
        items=items,
        # Finding ids stay as they were: they identify an issue once filed.
        proposed_issues=[i for i in old.proposed_issues if _open(i.finding_ids, open_ids)],
        notes=[
            f"{quiet} The items below were written then and may describe details that have changed.",
            # The first deterministic note says no model was used, and the
            # last may count groups that its own items left out.
            *(n for n in base.notes[1:] if "more group" not in n),
            *(f"From {day}: {note}" for note in old.notes),
        ],
    )
