"""Findings the owner has decided to live with, for good or for now.

`accept:` in muster.yaml is a list of rules:

    accept:
      - match: "settings:*:no-branch-protection"
        reason: Solo repos, I push to main
      - match: "vulns:widget:npm/vite/*"
        reason: Development only, waiting for the next major
        until: 2027-03-01      # a snooze: back in the brief on this day
        up_to: medium          # default high; anything worse still shows

`match` is a finding id (`collector:repo:key`, see `muster list`) in which `*`
and `?` are wildcards. The collector has to be spelled out, so that no one
rule can silence everything.

Accepting changes what is shown, not what is known. The history records every
finding as before, so ages stay true and a rule can be removed at any time.
What a rule matches is taken out of the lists, the counts, and what the agent
is given, and the brief says how many findings each rule is holding back.
A critical finding is never held back unless its rule says `up_to: critical`.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import date, datetime
from typing import Any

from muster.models import SEVERITIES, Facts, Finding, severity_rank, unit_severity, units
from muster.state import Diff

_KEYS = {"match", "reason", "until", "up_to"}


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    match: str
    reason: str
    until: date | None = None
    up_to: str = "high"

    def matches(self, finding: Finding) -> bool:
        # Not fnmatch: a "[" in an id is an ordinary character here.
        pattern = "".join(
            ".*" if c == "*" else "." if c == "?" else re.escape(c)
            for c in re.sub(r"\*+", "*", self.match)
        )
        return re.fullmatch(pattern, finding.id, re.DOTALL) is not None

    def expired(self, today: date) -> bool:
        return self.until is not None and today >= self.until


@dataclass(frozen=True)
class Accepted:
    """One rule and what it is holding back tonight."""

    rule: Rule
    count: int  # units
    worst: str
    repos: int


def parse_rules(raw: Any, collectors: Sequence[str]) -> list[Rule]:
    """The `accept:` list as rules. Raises RuleError saying which entry is wrong."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise RuleError("accept must be a list")
    rules = []
    for number, entry in enumerate(raw, 1):
        where = f"accept entry {number}"
        if not isinstance(entry, dict):
            raise RuleError(f"{where} must have `match` and `reason`")
        unknown = {str(key) for key in entry} - _KEYS
        if unknown:
            raise RuleError(f"{where} has unknown keys: {', '.join(sorted(unknown))}")
        match, reason = entry.get("match"), entry.get("reason")
        if not isinstance(match, str) or match.count(":") < 2:
            raise RuleError(f"{where}: match must look like collector:repo:key")
        if match.split(":")[0] not in collectors:
            raise RuleError(f"{where}: match must start with one of {', '.join(collectors)}")
        if not isinstance(reason, str) or not reason.strip():
            raise RuleError(f"{where}: a reason is required")
        until = entry.get("until")
        if isinstance(until, datetime) or not (until is None or isinstance(until, date)):
            raise RuleError(f"{where}: until must be a date, YYYY-MM-DD")
        up_to = entry.get("up_to", "high")
        if up_to not in SEVERITIES:
            raise RuleError(f"{where}: up_to must be one of {', '.join(SEVERITIES)}")
        rules.append(Rule(match, reason.strip(), until, up_to))
    return rules


def covering(finding: Finding, rules: Sequence[Rule]) -> Rule | None:
    return next(
        (
            rule
            for rule in rules
            if severity_rank(finding.severity) <= severity_rank(rule.up_to)
            and rule.matches(finding)
        ),
        None,
    )


def _count(findings: list[Finding]) -> str:
    n = len(units(findings))
    return f"{n} finding{'' if n == 1 else 's'}"


def apply(facts: Facts, diff: Diff, rules: Sequence[Rule]) -> tuple[Facts, Diff, list[str]]:
    """Tonight without what is accepted, and notes on rules that need a look.

    Returns copies; the ones passed in, which are what gets recorded, are left
    alone. Resolved and departed findings are kept: a fix is worth a line even
    when the problem had been accepted.
    """
    if not rules:
        return facts, diff, []
    today = datetime.fromisoformat(facts.generated_at).date()
    active = [rule for rule in rules if not rule.expired(today)]
    held: dict[Rule, list[Finding]] = {}
    shown: list[Finding] = []
    for finding in [*facts.findings, *diff.unread]:
        rule = covering(finding, active)
        if rule is None:
            shown.append(finding)
        else:
            held.setdefault(rule, []).append(finding)
    hidden = {finding.id for group in held.values() for finding in group}

    def keep(findings: list[Finding]) -> list[Finding]:
        return [finding for finding in findings if finding.id not in hidden]

    notes = []
    for rule in dict.fromkeys(rules):
        back = [finding for finding in shown if rule.matches(finding)]
        if rule.expired(today):
            if back:
                notes.append(
                    f"The snooze on {rule.match} ended on {rule.until}: {_count(back)} back in"
                    " this brief. Fix them, or change the rule."
                )
        elif back:
            notes.append(
                f"{_count(back)} matching the accept rule {rule.match} shown anyway: worse than"
                f" its up_to ({rule.up_to})."
            )
        elif rule not in held and not any(
            error.collector == rule.match.split(":")[0] for error in facts.errors
        ):
            notes.append(f"The accept rule {rule.match} holds nothing back; it can be removed.")

    accepted = [
        Accepted(rule, len(units(group)), unit_severity(group), len({f.repo for f in group}))
        for rule, group in held.items()
    ]
    accepted.sort(key=lambda row: (-severity_rank(row.worst), -row.count, row.rule.match))
    return (
        replace(facts, findings=keep(facts.findings)),
        replace(
            diff,
            new=keep(diff.new),
            persisting=keep(diff.persisting),
            unread=keep(diff.unread),
            accepted=accepted,
        ),
        notes,
    )
