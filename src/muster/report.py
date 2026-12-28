"""Render the morning brief as Markdown and as one self-contained HTML file.

Both renderers are pure functions of their arguments: no clock, no network,
no environment. The same inputs give byte-identical output.

Everything that did not originate in this module is treated as untrusted:
finding titles and details (PR titles, log lines), repo names, URLs, and the
agent's own prose (it read untrusted text). In HTML every such string goes
through `html.escape`, and only `https://` URLs become links. In Markdown the
same strings go through `md()`, which neutralizes table pipes, code spans,
links, raw HTML, autolinks, and @mentions, because the brief may be pasted
into a GitHub issue or a job summary.

Layout, top to bottom: headline and summary, a count strip, "Do first",
new, resolved, left the fleet, still open, could not check, the fleet table,
prompts ready to file, and spend. Empty sections are left out. On the first recorded
run everything is new by definition, so the findings are shown once as a
baseline instead of as a wall of "new".

Counting. Every number on the brief counts units of work, not raw findings
(see muster.models.units): findings of one collector in one repo that share
`evidence["group"]` are one row and count once, at the severity of the worst
member. So forty advisories against one package read as one line that says
"40 advisories", and the strip, the section headings, the severity headings,
and the fleet table all move by one when that package is upgraded.
"""

from __future__ import annotations

import html
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from muster.config import ALL_COLLECTORS
from muster.models import (
    SEVERITIES,
    Facts,
    Finding,
    severity_rank,
    unit_severity,
    unit_title,
    unit_where,
    units,
)
from muster.text import ZWSP, link_host_allowed, neutralize_at, one_line

if TYPE_CHECKING:
    from muster.accept import Accepted
    from muster.prompts import ProposedIssue
    from muster.state import Diff, SpendSummary
    from muster.triage import Brief

# Repos sharing one collector+key at one severity collapse into a single row
# once there are at least this many of them.
COLLAPSE_AT = 4
# "Do first" cites at most this many findings per item before "and N more".
MAX_REFS = 8
# In Markdown, an item citing more findings than this lists them unlinked.
MD_LINKED_REFS = 4
TIMES = "\u00d7"  # multiplication sign, as in "home (vulns x8)"
ADVISORY_CHARS = 110
DETAIL_CHARS = 240
TITLE_CHARS = 200
SEP = " \u00b7 "  # middle dot
FILE_HINT = (
    "Prompts for a coding agent, written from the findings above. `muster file` shows them in"
    " full, skips what is open, fixed, or under way, and creates nothing until told to."
)
FILE_HINT_HTML = FILE_HINT.replace("`muster file`", "<code>muster file</code>")

_WORST_FIRST = tuple(reversed(SEVERITIES))


# -- text hygiene ---------------------------------------------------------------

# C0/C1 controls, zero-width characters, and bidirectional overrides: none of
# them belong in a one-line title, and the last group can reorder what a
# reader sees.
_INVISIBLE = re.compile("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")
_SPACES = re.compile(r"\s+")


def _clean(text: object) -> str:
    """One line of plain text: no control characters, no runs of whitespace."""
    return one_line(text)


def _short(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def e(text: object) -> str:
    """Untrusted text to HTML text or attribute value."""
    return html.escape(_clean(text), quote=True)


_URL_FORBIDDEN = re.compile("[\\s<>\"'`\\\\^{}|\u0000-\u0020\u007f-\uffff]")
_NAME_OK = re.compile(r"[A-Za-z0-9._-]+\Z")


def safe_url(url: object) -> str | None:
    """Return `url` if it is a plain https URL to a host the brief may link
    to (muster.text.LINK_HOSTS: GitHub, OSV, GitHub's docs), else None.

    A finding's URL is whatever a collector, or a hand-edited facts.json,
    put there. Anything else is shown as text, never as a link.
    """
    if not isinstance(url, str) or not url.startswith("https://"):
        return None
    if _URL_FORBIDDEN.search(url):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    # user@host forms exist mostly to disguise where a link goes.
    if not parts.hostname or "@" in parts.netloc:
        return None
    return url if link_host_allowed(url) else None


def _repo_url(owner: str, repo: str) -> str | None:
    if _NAME_OK.match(owner) and _NAME_OK.match(repo):
        return safe_url(f"https://github.com/{owner}/{repo}")
    return None


_MD_BACKSLASH = re.compile(r"([\\`*_\[\]|~#])")
_MD_LEADING = re.compile(r"^(\d+)([.)])|^([-+=])")
_ZWSP = ZWSP


def md(text: object) -> str:
    """Untrusted text to inert inline Markdown.

    Raw HTML is entity-escaped; pipes, backticks, brackets, and emphasis
    markers are backslash-escaped. GitHub turns @name, #123, bare URLs, and
    www. hosts into live references after Markdown parsing, where a backslash
    no longer helps, so those get a zero-width space that breaks the pattern
    without changing what a reader sees.
    """
    out = _clean(text)
    out = out.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    out = _MD_BACKSLASH.sub(r"\\\1", out)
    out = _MD_LEADING.sub(lambda m: f"{m[1]}\\{m[2]}" if m[1] else f"\\{m[3]}", out)
    out = neutralize_at(out)
    out = out.replace("://", ":" + _ZWSP + "//")
    out = re.sub(r"(?i)\bwww\.", lambda m: m[0][:-1] + _ZWSP + ".", out)
    out = re.sub(r"#(?=\d)", "#" + _ZWSP, out)
    return out


def _md_link(label: str, url: object) -> str:
    """`label` is already neutralized. Links only to a safe https URL."""
    target = safe_url(url)
    if target is None:
        return label
    return f"[{label}]({target.replace('(', '%28').replace(')', '%29')})"


def _html_link(label: str, url: object) -> str:
    """`label` is already escaped HTML. Links only to a safe https URL."""
    target = safe_url(url)
    if target is None:
        return label
    return f'<a href="{html.escape(target, quote=True)}" rel="noopener noreferrer">{label}</a>'


# -- shared view model ------------------------------------------------------------


def _parse_time(text: object) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def _stamp(facts: Facts) -> str:
    moment = _parse_time(facts.generated_at)
    return moment.strftime("%Y-%m-%d %H:%M UTC") if moment else _clean(facts.generated_at)


def _day(facts: Facts) -> str:
    moment = _parse_time(facts.generated_at)
    return moment.strftime("%Y-%m-%d") if moment else _clean(facts.generated_at)[:10]


def _age_days(first_seen: str | None, now: datetime | None) -> int | None:
    then = _parse_time(first_seen) if first_seen else None
    if then is None or now is None:
        return None
    return max(0, (now - then).days)


def _days(days: int) -> str:
    return "<1d" if days == 0 else f"{days}d"


def _age_label(mode: str, ages: list[int | None]) -> str:
    """mode: "new", "baseline", "open" (still open), or "resolved"."""
    if mode == "new":
        return "new"
    if mode == "baseline":
        return ""  # every row would say "new"; the section says it once
    known = sorted(a for a in ages if a is not None)
    if not known:
        return ""
    span = _days(known[0]) if known[0] == known[-1] else f"{_days(known[0])} to {_days(known[-1])}"
    return f"after {span}" if mode == "resolved" else span


def _plural(count: int, word: str, plural: str | None = None) -> str:
    return f"{count} {word if count == 1 else plural or word + 's'}"


@dataclass(frozen=True)
class _Row:
    """One line in a findings list.

    kind "single": one finding. "repos": the same finding in several repos,
    `findings` sorted by repo. "package": several findings of one group in
    one repo (one package's advisories), `findings` worst first.
    """

    severity: str
    collector: str
    title: str
    detail: str
    age: str
    findings: tuple[Finding, ...]
    kind: str = "single"

    @property
    def collapsed(self) -> bool:
        return self.kind == "repos"

    @property
    def units(self) -> int:
        """How much this row adds to a count: a package group counts once."""
        return len(self.findings) if self.kind == "repos" else 1


def _count(findings: Iterable[Finding]) -> int:
    return len(units(findings))


def _member_label(finding: Finding) -> str:
    """What one member of a package group is called: its advisory id."""
    label = finding.evidence.get("advisory") if isinstance(finding.evidence, dict) else None
    return _clean(label or finding.key.rsplit("/", 1)[-1])


def _member_summary(finding: Finding) -> str:
    summary = finding.evidence.get("summary") if isinstance(finding.evidence, dict) else None
    return _short(_clean(summary or finding.title), ADVISORY_CHARS)


def _common_title(titles: list[str]) -> str | None:
    """One title for a group whose members differ only in a few words.

    "3 open Dependabot PRs" and "8 open Dependabot PRs" become "N open
    Dependabot PRs". Returns None when the titles do not line up word for
    word, in which case the group is not collapsed.
    """
    if len(set(titles)) == 1:
        return titles[0]
    split = [title.split(" ") for title in titles]
    if len({len(words) for words in split}) != 1:
        return None
    merged: list[str] = []
    for column in zip(*split, strict=True):
        if len(set(column)) == 1:
            merged.append(column[0])
        elif all(word.isdigit() for word in column):
            merged.append("N")
        else:
            merged.append("...")
    if sum(1 for word in merged if word not in ("N", "...")) * 2 < len(merged):
        return None
    return " ".join(merged)


def _build_rows(
    findings: Iterable[Finding],
    first_seen: dict[str, str],
    now: datetime | None,
    mode: str,
    *,
    detail_for_all: bool,
) -> list[tuple[str, list[_Row]]]:
    """Group findings by severity (worst first).

    One group's findings in one repo become a single "package" row; what is
    left collapses across repos when enough of them share a finding.
    """
    by_severity: dict[str, list[tuple[tuple, _Row]]] = {}
    buckets: dict[tuple[str, str, str], list[Finding]] = {}
    for unit in units(findings):
        if len(unit) == 1:
            finding = unit[0]
            key = (finding.severity, finding.collector, finding.key)
            buckets.setdefault(key, []).append(finding)
            continue
        members = sorted(unit, key=lambda f: (-severity_rank(f.severity), f.key))
        severity = unit_severity(members)
        title = _short(_clean(unit_title(members)), TITLE_CHARS)
        row = _Row(
            severity=severity,
            collector=members[0].collector,
            title=title,
            detail=_short(_clean(unit_where(members)), DETAIL_CHARS),
            age=_age_label(mode, [_age_days(first_seen.get(f.id), now) for f in members]),
            findings=tuple(members),
            kind="package",
        )
        order = (1, 0, members[0].repo, members[0].collector, title)
        by_severity.setdefault(severity, []).append((order, row))

    def add(severity: str, collector: str, members: list[Finding], shared: str = "") -> None:
        members = sorted(members, key=lambda f: (f.repo, f.key))
        ages = [_age_days(first_seen.get(f.id), now) for f in members]
        many = len(members) > 1
        if many:
            title = shared
            detail = ""
        else:
            title = _clean(members[0].title)
            wanted = detail_for_all or (
                mode != "resolved" and severity_rank(severity) >= severity_rank("high")
            )
            detail = _short(_clean(members[0].detail), DETAIL_CHARS) if wanted else ""
        row = _Row(
            severity=severity,
            collector=collector,
            title=_short(title, TITLE_CHARS) or "(untitled)",
            detail=detail,
            age=_age_label(mode, ages),
            findings=tuple(members),
            kind="repos" if many else "single",
        )
        order = (0 if many else 1, -len(members) if many else 0, members[0].repo, collector, title)
        by_severity.setdefault(severity, []).append((order, row))

    for (severity, collector, _key), members in buckets.items():
        shared = None
        if len({f.repo for f in members}) >= COLLAPSE_AT:
            shared = _common_title([_clean(f.title) for f in members])
        if shared:
            add(severity, collector, members, shared)
            continue
        # The titles do not line up as a whole ("No Dependabot config" beside
        # "Dependabot config does not cover pip"), but the repos that share
        # one exact title still read better as one row.
        by_title: dict[str, list[Finding]] = {}
        for member in members:
            by_title.setdefault(_clean(member.title), []).append(member)
        for title, same in by_title.items():
            if len({f.repo for f in same}) >= COLLAPSE_AT:
                add(severity, collector, same, title)
            else:
                for member in same:
                    add(severity, collector, [member])

    return [
        (severity, [row for _, row in sorted(by_severity[severity], key=lambda pair: pair[0])])
        for severity in _WORST_FIRST
        if severity in by_severity
    ]


@dataclass(frozen=True)
class _FleetRow:
    repo: str
    worst: str
    counts: dict[str, int]
    total: int
    unchecked: frozenset[str]  # collectors that could not read this repo


@dataclass(frozen=True)
class _Unchecked:
    # (collector, repos, check, message): one entry per distinct failure, with
    # the repos it hit; repos is None for a fleet-wide error.
    errors: list[tuple[str, list[str] | None, str | None, str]]
    error_count: int  # one per collector and repo that failed
    not_run: list[str]  # known collectors that did not run at all
    fleet_wide: list[str]  # collectors unread for every repo (not run, or errored whole)
    unread: list[tuple[str, list[_Row]]]
    unread_count: int

    @property
    def total(self) -> int:
        return self.error_count + len(self.not_run) + self.unread_count


@dataclass(frozen=True)
class _View:
    owner: str
    day: str
    stamp: str
    baseline: bool
    headline: str
    summary: str
    deterministic: bool
    open_by_severity: list[tuple[str, int]]
    new: list[tuple[str, list[_Row]]]
    resolved: list[tuple[str, list[_Row]]]
    persisting: list[tuple[str, list[_Row]]]
    n_new: int
    n_resolved: int
    n_persisting: int
    departed: list[tuple[str, int, str]]  # repo, units closed, worst severity
    n_departed: int
    accepted: list[tuple[str, str]]  # what a rule matches, and the rest of its line
    n_accepted: int
    grouped: bool  # some row stands for several findings of one package
    unchecked: _Unchecked
    collectors: list[str]
    fleet: list[_FleetRow]
    clean: list[str]
    repo_count: int
    by_id: dict[str, Finding]


def _is_baseline(diff: Diff) -> bool:
    flag = getattr(diff, "baseline", None)
    if flag is not None:
        return bool(flag)
    return bool(diff.new) and not (diff.persisting or diff.resolved or diff.unread)


def _severity(value: object) -> str:
    return value if value in SEVERITIES else "info"


def _view(facts: Facts, diff: Diff, brief: Brief) -> _View:
    now = _parse_time(facts.generated_at)
    baseline = _is_baseline(diff)
    first_seen = diff.first_seen

    by_id: dict[str, Finding] = {}
    gone = list(getattr(diff, "departed", None) or [])
    for group in (gone, diff.resolved, diff.unread, diff.persisting, diff.new, facts.findings):
        for finding in group:
            by_id[finding.id] = finding

    # Everything open right now: what this run saw plus what it could not re-check.
    seen_ids = {f.id for f in facts.findings}
    open_now = list(facts.findings) + [f for f in diff.unread if f.id not in seen_ids]
    open_units = units(open_now)
    severity_counts = Counter(unit_severity(unit) for unit in open_units)
    open_by_severity = [(s, severity_counts[s]) for s in _WORST_FIRST if severity_counts[s]]

    known = list(ALL_COLLECTORS)
    extra = {f.collector for f in open_now} | set(facts.collectors_run)
    extra |= {err.collector for err in facts.errors}
    collectors = known + sorted(extra - set(known))

    not_run = [c for c in collectors if c not in facts.collectors_run]
    whole = {err.collector for err in facts.errors if err.repo is None}
    fleet_wide = [c for c in collectors if c in whole or c in not_run]
    # The same failure in forty repos is one line naming the repos.
    same: dict[tuple[str, str, str, bool], list[str]] = {}
    for err in facts.errors:
        key = (err.collector, getattr(err, "check", None) or "", _clean(err.message), err.repo is None)
        same.setdefault(key, [])
        if err.repo is not None:
            same[key].append(err.repo)
    errors = sorted(
        (
            (collector, None if whole_fleet else sorted(set(names)), check or None, message)
            for (collector, check, message, whole_fleet), names in same.items()
        ),
        key=lambda item: (item[0], item[1] or [], item[2] or "", item[3]),
    )
    unchecked = _Unchecked(
        errors=errors,
        error_count=len(facts.errors),
        not_run=not_run,
        fleet_wide=fleet_wide,
        unread=_build_rows(diff.unread, first_seen, now, "open", detail_for_all=False),
        unread_count=_count(diff.unread),
    )

    repo_errors: dict[str, set[str]] = {}
    for err in facts.errors:
        if err.repo is not None:
            repo_errors.setdefault(err.repo, set()).add(err.collector)
    unread_by_repo: dict[str, set[str]] = {}
    for finding in diff.unread:
        if finding.collector not in fleet_wide:
            unread_by_repo.setdefault(finding.repo, set()).add(finding.collector)

    per_repo: dict[str, list[Finding]] = {repo.name: [] for repo in facts.repos}
    for finding in open_now:
        per_repo.setdefault(finding.repo, []).append(finding)
    for name in repo_errors:
        per_repo.setdefault(name, [])

    fleet: list[_FleetRow] = []
    clean: list[str] = []
    for name, found in per_repo.items():
        marks = frozenset(repo_errors.get(name, set()) | unread_by_repo.get(name, set()))
        if not found and not marks:
            clean.append(name)
            continue
        worst = max((f.severity for f in found), key=severity_rank, default="")
        repo_units = units(found)
        counts = Counter(unit[0].collector for unit in repo_units)
        fleet.append(_FleetRow(name, worst, dict(counts), len(repo_units), marks))
    fleet.sort(
        key=lambda row: (-severity_rank(row.worst) if row.worst else 1, -row.total, row.repo)
    )
    clean.sort()

    headline = _clean(brief.headline)
    if not headline:
        headline = (
            f"{_plural(len(open_units), 'open finding')} across {_plural(len(per_repo), 'repo')}"
        )

    by_repo: dict[str, list[Finding]] = {}
    for finding in gone:
        by_repo.setdefault(finding.repo, []).append(finding)
    departed = [
        (repo, _count(found), max((f.severity for f in found), key=severity_rank))
        for repo, found in sorted(by_repo.items())
    ]
    shown = (diff.new, diff.resolved, diff.persisting, diff.unread)

    return _View(
        owner=_clean(facts.owner),
        day=_day(facts),
        stamp=_stamp(facts),
        baseline=baseline,
        headline=headline,
        summary=_clean(brief.summary),
        deterministic=brief.mode == "deterministic",
        open_by_severity=open_by_severity,
        new=_build_rows(
            diff.new,
            first_seen,
            now,
            "baseline" if baseline else "new",
            detail_for_all=not baseline,
        ),
        resolved=_build_rows(diff.resolved, first_seen, now, "resolved", detail_for_all=False),
        persisting=_build_rows(diff.persisting, first_seen, now, "open", detail_for_all=False),
        n_new=_count(diff.new),
        n_resolved=_count(diff.resolved),
        n_persisting=_count(diff.persisting),
        departed=departed,
        n_departed=sum(count for _, count, _ in departed),
        accepted=[_accepted_line(row) for row in diff.accepted],
        n_accepted=sum(row.count for row in diff.accepted),
        grouped=any(len(unit) > 1 for group in shown for unit in units(group)),
        unchecked=unchecked,
        collectors=collectors,
        fleet=fleet,
        clean=clean,
        repo_count=len(per_repo),
        by_id=by_id,
    )


def _strip(view: _View) -> list[tuple[str, int, str]]:
    """The count strip: (label, count, anchor)."""
    if view.baseline:
        tiles = [("open (baseline)", view.n_new, "new")]
    else:
        tiles = [
            ("new", view.n_new, "new"),
            ("resolved", view.n_resolved, "resolved"),
            ("still open", view.n_persisting, "open"),
        ]
    if view.n_departed:
        tiles.append(("left the fleet", view.n_departed, "departed"))
    if view.n_accepted:
        tiles.append(("accepted", view.n_accepted, "accepted"))
    tiles.append(("could not check", view.unchecked.total, "unchecked"))
    return tiles


_GROUP_NOTE = "Several advisories against one package in one repo count once, at the worst severity."
_DEPARTED_NOTE = (
    "Closed without being fixed: these repos are no longer checked (archived, renamed,"
    " excluded, or untouched for longer than the cutoff)."
)


_ACCEPTED_NOTE = (
    "Open, and left out of everything above by an accept rule in the config. Nothing here was fixed."
)


def _accepted_line(row: Accepted) -> tuple[str, str]:
    """An accept rule's line as (its match, the text after it)."""
    text = f"{_plural(row.count, 'finding')} in {_plural(row.repos, 'repo')}, worst {row.worst}"
    if row.rule.until:
        text += f", until {row.rule.until}"
    return _clean(row.rule.match), f"{text}. {_clean(row.rule.reason)}"


def _departed_line(repo: str, count: int, worst: str) -> tuple[str, str, str]:
    """A departed repo's line as (text before the name, the name, text after)."""
    were = "was" if count == 1 else "were"
    return (
        f"{_plural(count, 'finding')} in ",
        repo,
        f" {were} closed because the repo is no longer checked (worst: {worst}).",
    )


def _open_line(view: _View) -> str:
    if not view.open_by_severity:
        return f"Nothing open across {_plural(view.repo_count, 'repo')}."
    parts = ", ".join(f"{count} {severity}" for severity, count in view.open_by_severity)
    return f"Open now: {parts}, across {_plural(view.repo_count, 'repo')}."


def _money(amount: float) -> str:
    if 0 < amount < 0.01:
        return "<$0.01"
    return f"${amount:,.2f}"


def _spend_lines(brief: Brief, spend: SpendSummary) -> tuple[list[str], str | None, int | None]:
    """Plain-text spend lines, an optional warning, and percent of budget used."""
    lines: list[str] = []
    deterministic = brief.mode == "deterministic"
    unknown = bool(getattr(brief, "cost_unknown", False))
    if brief.mode == "carried":
        lines.append("This run: the agent was not needed and cost nothing.")
    # Cost first: a failed agent attempt is paid for even though the brief
    # that came out of the run is the deterministic one.
    elif brief.cost_usd or unknown or not deterministic:
        if brief.cost_usd is not None and not unknown:
            parts = [_money(brief.cost_usd)]
        elif unknown:
            parts = ["cost unknown (the agent session ended before reporting it)"]
        else:
            parts = ["cost not reported"]
        if brief.model:
            parts.append(_clean(brief.model))
        if brief.turns:
            parts.append(_plural(brief.turns, "turn"))
        if brief.input_tokens or brief.output_tokens:
            parts.append(f"{brief.input_tokens:,} tokens in, {brief.output_tokens:,} out")
        line = "This run: " + SEP.join(parts)
        if deterministic:
            line += ". The agent attempt failed, so the brief is deterministic."
        if unknown:
            line += " The totals below do not include this attempt."
        lines.append(line)
    else:
        lines.append("This run: no model was used. The brief is deterministic and cost nothing.")

    budget = spend.monthly_budget_usd
    month = f"{_clean(spend.month)} to date: {_money(spend.month_to_date_usd)}"
    percent: int | None = None
    if budget > 0:
        percent = round(100 * spend.month_to_date_usd / budget)
        month += f" of {_money(budget)} budget ({percent}%)"
    month += f", over {_plural(spend.runs_this_month, 'run')}"
    lines.append(month)
    lines.append(f"Projected month end: {_money(spend.projected_month_usd)}")

    warning = None
    if budget > 0 and spend.month_to_date_usd >= budget:
        warning = "The monthly budget is spent."
    elif budget > 0 and spend.projected_month_usd > budget:
        warning = "At this rate the month ends over budget."
    return lines, warning, percent


def _item_refs(item: object, by_id: dict[str, Finding]) -> tuple[list[tuple[Finding, int]], int]:
    """What an item cites, as (first finding, how many) per repo and
    collector, in citation order, plus how many findings were left off."""
    grouped: dict[tuple[str, str], list] = {}
    seen: set[str] = set()
    for finding_id in getattr(item, "finding_ids", None) or []:
        finding = by_id.get(finding_id)
        if finding is not None and finding.id not in seen:
            seen.add(finding.id)
            entry = grouped.setdefault((finding.repo, finding.collector), [finding, 0])
            entry[1] += 1
    refs = [(finding, count) for finding, count in grouped.values()]
    return refs[:MAX_REFS], sum(count for _, count in refs[MAX_REFS:])


def _ref_text(ref: tuple[Finding, int], owner: str, escape, link, *, linked: bool = True) -> str:
    """"home (ci)" linked to the finding, or "home (vulns x8)" linked to the repo."""
    finding, count = ref
    name = escape(finding.repo)
    if count == 1:
        target = finding.url
        what = escape(finding.collector)
    else:
        target = _repo_url(owner, finding.repo)
        what = f"{escape(finding.collector)} {TIMES}{count}"
    return f"{link(name, target) if linked else name} ({what})"


_BASELINE_NOTE = (
    "This is the first recorded run, so there is nothing to compare against yet. "
    "Everything below is open as of now. From the next run on, this splits into "
    "new, resolved, and still open."
)
_UNCHECKED_NOTE = "Nothing in this section was verified this run. Read it as unknown, not as clean."
_UNREAD_NOTE = (
    "Open before this run and not re-checked. They stay open; none were counted as resolved."
)


# -- Markdown ---------------------------------------------------------------------


def _md_rows(groups: list[tuple[str, list[_Row]]], out: list[str]) -> None:
    for severity, rows in groups:
        out.append(f"**{severity.upper()}** ({sum(row.units for row in rows)})")
        out.append("")
        for row in rows:
            if row.kind == "package":
                finding = row.findings[0]
                meta = [md(finding.repo), md(row.collector)]
                if row.age:
                    meta.append(row.age)
                out.append(f"- {md(row.title)}{SEP}{SEP.join(meta)}")
                if row.detail:
                    out.append(f"  {md(row.detail)}")
                by_level: dict[str, list[Finding]] = {}
                for member in row.findings:
                    by_level.setdefault(member.severity, []).append(member)
                for level, members in by_level.items():
                    links = ", ".join(_md_link(md(_member_label(m)), m.url) for m in members)
                    out.append(f"  - {level} ({len(members)}): {links}")
            elif row.collapsed:
                meta = [f"**{len(row.findings)} repos**", md(row.collector)]
                if row.age:
                    meta.append(row.age)
                out.append(f"- {md(row.title)}{SEP}{SEP.join(meta)}")
                # Names only: dozens of long URLs make the raw text unreadable,
                # and the fleet table below links every repo.
                out.append("  " + ", ".join(md(f.repo) for f in row.findings))
            else:
                finding = row.findings[0]
                meta = [md(finding.repo), md(row.collector)]
                if row.age:
                    meta.append(row.age)
                out.append(f"- {_md_link(md(row.title), finding.url)}{SEP}{SEP.join(meta)}")
                if row.detail:
                    out.append(f"  {md(row.detail)}")
        out.append("")


def render_markdown(
    facts: Facts,
    diff: Diff,
    brief: Brief,
    spend: SpendSummary,
    prompts: Sequence[ProposedIssue] = (),
) -> str:
    view = _view(facts, diff, brief)
    out: list[str] = [f"# muster{SEP}{md(view.owner)}{SEP}{view.day}", ""]
    out += [f"**{md(view.headline)}**", ""]
    if view.summary:
        out += [md(view.summary), ""]

    out += [SEP.join(f"**{count} {label}**" for label, count, _ in _strip(view)), ""]
    tail = f"{_open_line(view)} Generated {view.stamp}."
    if view.deterministic:
        tail += " Deterministic brief, no model used."
    if brief.mode == "carried":
        tail += " Quiet night: the analysis is from the last agent brief."
    if view.grouped:
        tail += f" {_GROUP_NOTE}"
    out += [tail, ""]

    if brief.items:
        out += ["## Do first", ""]
        for number, item in enumerate(brief.items, 1):
            out.append(f"{number}. **{_severity(item.severity).upper()}{SEP}{md(item.title)}**")
            if _clean(item.analysis):
                out += ["", f"   {md(item.analysis)}"]
            if _clean(item.action):
                out += ["", f"   **Next:** {md(item.action)}"]
            refs, more = _item_refs(item, view.by_id)
            if refs:
                linked = len(refs) <= MD_LINKED_REFS
                links = ", ".join(
                    _ref_text(ref, view.owner, md, _md_link, linked=linked) for ref in refs
                )
                out += ["", f"   Findings: {links}" + (f", and {more} more" if more else "")]
            out.append("")

    if view.baseline and view.new:
        out += [f"## Baseline: open findings ({view.n_new})", "", _BASELINE_NOTE, ""]
        _md_rows(view.new, out)
    elif view.new:
        out += [f"## New since last night ({view.n_new})", ""]
        _md_rows(view.new, out)

    if view.resolved:
        out += [f"## Resolved since last night ({view.n_resolved})", ""]
        _md_rows(view.resolved, out)

    if view.departed:
        out += [f"## Left the fleet ({view.n_departed})", "", _DEPARTED_NOTE, ""]
        for repo, count, worst in view.departed:
            before, name, after = _departed_line(repo, count, worst)
            out.append(f"- {before}{md(name)}{after}")
        out.append("")

    if view.persisting:
        out += [f"## Still open ({view.n_persisting})", ""]
        _md_rows(view.persisting, out)

    unchecked = view.unchecked
    if unchecked.total:
        out += [f"## Could not check ({unchecked.total})", "", _UNCHECKED_NOTE, ""]
        if unchecked.not_run:
            names = ", ".join(md(name) for name in unchecked.not_run)
            out += [f"**Collectors not run this time:** {names}", ""]
        if unchecked.errors:
            out += ["**Errors**", ""]
            for collector, repos, check, message in unchecked.errors:
                scope = f"{SEP}{md(check)} check only" if check else ""
                out.append(f"- {md(collector)}{SEP}{_where(repos, md)}{scope}: {md(message)}")
            out.append("")
        if unchecked.unread:
            out += [f"**Unread findings ({unchecked.unread_count})**", "", _UNREAD_NOTE, ""]
            _md_rows(unchecked.unread, out)

    if view.accepted:
        out += [f"## Accepted ({view.n_accepted})", "", _ACCEPTED_NOTE, ""]
        out += [f"- **{md(match)}**: {md(text)}" for match, text in view.accepted] + [""]

    if view.fleet or view.clean:
        out += [f"## Fleet ({_plural(view.repo_count, 'repo')})", ""]
        if view.fleet:
            header = ["Repo", "Worst", *view.collectors, "Total"]
            out.append("| " + " | ".join(header) + " |")
            out.append("|---|---|" + "--:|" * (len(view.collectors) + 1))
            for row in view.fleet:
                cells = [_md_link(md(row.repo), _repo_url(view.owner, row.repo))]
                cells.append(row.worst.upper() if row.worst else "?")
                for collector in view.collectors:
                    cells.append(_cell(row, collector, unchecked.fleet_wide))
                cells.append(str(row.total))
                out.append("| " + " | ".join(cells) + " |")
            out.append("")
            if unchecked.fleet_wide or any(row.unchecked for row in view.fleet):
                out += ["? means that collector could not check that repo this run.", ""]
        if view.clean:
            out += [_clean_line(view, md), ""]

    if prompts:
        out += [f"## Ready to file ({len(prompts)})", "", FILE_HINT, ""]
        for prompt in prompts:
            covers = "covers " + _plural(len(prompt.finding_ids), "finding")
            out.append(
                f"- {prompt.severity.upper()}{SEP}{md(prompt.repo)}{SEP}"
                f"{md(prompt.title.removeprefix('Prompt: '))}{SEP}{covers}"
            )
        out.append("")

    out += ["## Spend", ""]
    lines, warning, _percent = _spend_lines(brief, spend)
    out += [f"- {line}" for line in lines]
    if warning:
        out.append(f"- **{warning}**")
    out.append("")
    if brief.notes:
        out += ["**Notes on this run**", ""]
        out += [f"- {md(note)}" for note in brief.notes]
        out.append("")

    while out and out[-1] == "":
        out.pop()
    return "\n".join(out) + "\n"


def _where(repos: list[str] | None, escape) -> str:
    """Which repos an error hit: "all repos", one name, or a count and names."""
    if repos is None:
        return "all repos"
    if len(repos) == 1:
        return escape(repos[0])
    return f"{len(repos)} repos ({', '.join(escape(name) for name in repos)})"


def _cell(row: _FleetRow, collector: str, fleet_wide: list[str]) -> str:
    count = row.counts.get(collector, 0)
    unknown = collector in row.unchecked or collector in fleet_wide
    if unknown:
        return f"{count}?" if count else "?"
    return str(count) if count else ""


def _clean_line(view: _View, escape) -> str:
    names = ", ".join(escape(name) for name in view.clean)
    count = _plural(len(view.clean), "repo")
    nothing = "nothing open that is not accepted" if view.n_accepted else "nothing found"
    if view.unchecked.fleet_wide:
        skipped = ", ".join(escape(name) for name in view.unchecked.fleet_wide)
        return f"{count} with {nothing}, but not checked by {skipped}: {names}"
    if view.n_accepted:
        return f"{count} with {nothing}: {names}"
    return f"{count} clean: {names}"


def _block(text: object) -> list[str]:
    """Multi-line untrusted text as lines safe for a literal block."""
    lines = []
    for raw in ("" if text is None else str(text)).expandtabs(4).splitlines():
        lines.append(_INVISIBLE.sub("", raw).rstrip())
    while lines and not lines[-1]:
        lines.pop()
    while lines and not lines[0]:
        lines.pop(0)
    return lines


# -- HTML -------------------------------------------------------------------------

# Severity badge colors as (background, text) per theme. Chosen so each pair
# clears WCAG AA (4.5:1); tests/test_report.py computes the ratios.
BADGE_COLORS: dict[str, dict[str, tuple[str, str]]] = {
    "light": {
        "critical": ("#a50e1a", "#ffffff"),
        "high": ("#fbdcd4", "#7a1c0a"),
        "medium": ("#fbeab8", "#5e3f00"),
        "low": ("#dbe7fb", "#1a4a94"),
        "info": ("#e8ebef", "#434c58"),
    },
    "dark": {
        "critical": ("#ff8a80", "#3b0004"),
        "high": ("#5a1d12", "#ffc4b5"),
        "medium": ("#4a3600", "#ffdf8a"),
        "low": ("#1a3157", "#b9d2ff"),
        "info": ("#2a313a", "#c3cad4"),
    },
}

# Page colors per theme. `text`, `muted`, and `link` must clear AA on both
# `bg` and `card`; `warn_text` must clear it on `warn_bg`.
PAGE_COLORS: dict[str, dict[str, str]] = {
    "light": {
        "bg": "#f4f5f7",
        "card": "#ffffff",
        "text": "#1a1d21",
        "muted": "#55606e",
        "line": "#d5dae1",
        "link": "#0b50c0",
        "warn_bg": "#fff3d1",
        "warn_line": "#a86400",
        "warn_text": "#4f3300",
        "accent": "#1f6f43",
    },
    "dark": {
        "bg": "#0f1216",
        "card": "#181c22",
        "text": "#e6e9ee",
        "muted": "#a3adba",
        "line": "#2f3742",
        "link": "#8ab4f8",
        "warn_bg": "#33270a",
        "warn_line": "#d9a13a",
        "warn_text": "#ffe2a6",
        "accent": "#6fcf97",
    },
}


def _theme_vars(theme: str) -> str:
    parts = [f"--{name.replace('_', '-')}:{value}" for name, value in PAGE_COLORS[theme].items()]
    for severity in _WORST_FIRST:
        background, text = BADGE_COLORS[theme][severity]
        # The group edge uses whichever of the pair stands out from the page.
        edge = background if severity == "critical" else text
        parts += [
            f"--{severity}-bg:{background}",
            f"--{severity}-fg:{text}",
            f"--{severity}-edge:{edge}",
        ]
    return ";".join(parts)


_CSS_BODY = """
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);overflow-wrap:anywhere;
font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
main{max-width:62rem;margin:0 auto;padding:1.25rem 1rem 3rem}
a{color:var(--link);text-underline-offset:2px}
h1{font-size:1.5rem;line-height:1.25;margin:.25rem 0 .5rem;letter-spacing:-.01em}
h2{font-size:1.125rem;margin:0 0 .75rem;display:flex;align-items:baseline;gap:.5rem;flex-wrap:wrap}
h2 .n{font-weight:400;color:var(--muted);font-size:.9375rem}
h3{font-size:.9375rem;margin:1rem 0 .375rem;display:flex;align-items:center;gap:.5rem}
h3 .n{font-weight:400;color:var(--muted)}
p{margin:0 0 .75rem}
ul,ol{margin:0;padding:0;list-style:none}
.eyebrow{color:var(--muted);font-size:.8125rem;margin:0}
.eyebrow b{color:var(--text);letter-spacing:.04em}
.summary{font-size:1.0625rem;max-width:46rem}
.note,.detail,.meta,.repos,.refs,.legend{color:var(--muted);font-size:.875rem}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(4.5rem,1fr));gap:.5rem;
margin:1rem 0 .5rem}
.stats li{background:var(--card);border:1px solid var(--line);border-radius:10px}
.stats a,.stats div{display:block;padding:.5rem .625rem;color:inherit;text-decoration:none}
.stats b{display:block;font-size:1.625rem;line-height:1.15;font-variant-numeric:tabular-nums}
.stats span{display:block;color:var(--muted);font-size:.8125rem;line-height:1.25}
.stats li.warn{background:var(--warn-bg);border-color:var(--warn-line)}
.stats li.warn b,.stats li.warn span{color:var(--warn-text)}
section{background:var(--card);border:1px solid var(--line);border-radius:12px;
padding:1rem;margin:1rem 0 0}
.badge{display:inline-block;font-size:.6875rem;font-weight:700;letter-spacing:.05em;
line-height:1;padding:.3125rem .4375rem;border-radius:5px;white-space:nowrap;vertical-align:.1em}
.rows{border-left:3px solid var(--line);padding-left:.75rem}
.row{display:flex;flex-wrap:wrap;gap:.125rem 1rem;justify-content:space-between;
padding:.4375rem 0;border-top:1px solid var(--line)}
.row:first-child{border-top:0}
.what{flex:1 1 22rem;min-width:0}
.what p{margin:.125rem 0 0}
.meta{flex:0 1 auto;font-variant-numeric:tabular-nums}
.meta b{color:var(--text)}
.age-new{color:var(--accent);font-weight:600}
.first li{border-top:1px solid var(--line);padding:.875rem 0 .25rem}
.first li:first-child{border-top:0;padding-top:0}
.first h3{margin:0 0 .375rem;font-size:1rem;align-items:baseline;flex-wrap:wrap}
.first .num{color:var(--muted);font-weight:400;font-variant-numeric:tabular-nums}
.next{border-left:3px solid var(--accent);padding-left:.625rem}
.unchecked{background:var(--warn-bg);border-color:var(--warn-line)}
.unchecked,.unchecked .note,.unchecked .meta,.unchecked .detail,.unchecked .repos,
.unchecked h2 .n,.unchecked h3 .n{color:var(--warn-text)}
.unchecked .rows{border-left-color:var(--warn-line)}
.unchecked .row{border-top-color:var(--warn-line)}
.unchecked a{color:inherit}
.plain li{padding:.25rem 0}
.scroll{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{border-collapse:collapse;width:100%;font-size:.9375rem;font-variant-numeric:tabular-nums}
th,td{text-align:right;padding:.375rem .5rem;border-top:1px solid var(--line);white-space:nowrap}
th{font-size:.8125rem;color:var(--muted);font-weight:600;border-top:0}
th:first-child,td:first-child,th:nth-child(2),td:nth-child(2){text-align:left}
td.z{color:var(--muted)}
td.q{color:var(--warn-text);background:var(--warn-bg);font-weight:600}
details{border-top:1px solid var(--line);padding:.5rem 0}
details:first-of-type{border-top:0}
summary{cursor:pointer}
summary .meta{margin-left:.375rem}
summary .n{color:var(--muted);font-size:.9375rem}
.sev>summary{margin-top:.5rem}
.what details{border:0;padding:0}
.adv{margin:.375rem 0 .25rem;font-size:.875rem}
.adv li{padding:.1875rem 0}
pre{margin:.5rem 0 0;padding:.75rem;background:var(--bg);border:1px solid var(--line);
border-radius:8px;white-space:pre-wrap;overflow-wrap:anywhere;
font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
.bar{height:.5rem;border-radius:999px;background:var(--line);overflow:hidden;margin:.25rem 0 .75rem;
max-width:24rem}
.bar i{display:block;height:100%;background:var(--accent)}
.bar.over i{background:var(--warn-line)}
.warnline{color:var(--warn-text);background:var(--warn-bg);border:1px solid var(--warn-line);
border-radius:8px;padding:.375rem .625rem;display:inline-block}
footer{color:var(--muted);font-size:.8125rem;margin-top:1.25rem}
@media (max-width:640px){
h1{font-size:1.3125rem}
section{padding:.875rem .75rem}
.first h3>span:last-child{flex-basis:100%}
.fleet thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.fleet table,.fleet tbody{display:block}
.fleet tr{display:block;position:relative;padding:.5rem 0;border-top:1px solid var(--line)}
.fleet tr:first-child{border-top:0}
.fleet td{border:0;padding:0;white-space:normal;text-align:left}
.fleet td:first-child{display:block;font-weight:600;padding-right:5.5rem}
.fleet td:nth-child(2){position:absolute;top:.5rem;right:0}
.fleet td.c{display:inline-block;font-size:.875rem;margin:.125rem .75rem 0 0}
.fleet td.c::before{content:attr(data-l) " ";color:var(--muted);font-weight:400}
.fleet td.z{display:none}
.fleet td.q{padding:0 .25rem;border-radius:4px}
}
"""


def _css() -> str:
    badge_rules = "".join(
        f".badge.{s}{{background:var(--{s}-bg);color:var(--{s}-fg)}}"
        f".sev-{s}>.rows{{border-left-color:var(--{s}-edge)}}"
        for s in _WORST_FIRST
    )
    return (
        f":root{{color-scheme:light dark;{_theme_vars('light')}}}\n"
        f"@media (prefers-color-scheme:dark){{:root{{{_theme_vars('dark')}}}}}"
        f"{_CSS_BODY}{badge_rules}\n"
    )


_CSP = (
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
    "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
)


def _badge(severity: str) -> str:
    severity = _severity(severity)
    return f'<span class="badge {severity}">{severity.upper()}</span>'


def _html_meta(parts: list[str]) -> str:
    return f'<div class="meta">{SEP.join(part for part in parts if part)}</div>'


def _html_age(age: str) -> str:
    if not age:
        return ""
    return f'<span class="age-new">{age}</span>' if age == "new" else age


def _html_rows(groups: list[tuple[str, list[_Row]]], out: list[str], *, fold_info: bool) -> None:
    for severity, rows in groups:
        fold = fold_info and severity == "info"
        count = f'<span class="n">{sum(row.units for row in rows)}</span>'
        if fold:
            out.append(
                f'<details class="sev sev-{severity}"><summary>{_badge(severity)} '
                f'{count} <span class="meta">context only, open to show</span></summary>'
            )
        else:
            out.append(f'<div class="sev sev-{severity}"><h3>{_badge(severity)} {count}</h3>')
        out.append('<ul class="rows">')
        for row in rows:
            if row.kind == "package":
                finding = row.findings[0]
                members = "".join(
                    f"<li>{_badge(m.severity)} {_html_link(e(_member_label(m)), m.url)} "
                    f"{e(_member_summary(m))}</li>"
                    for m in row.findings
                )
                detail = f'<p class="detail">{e(row.detail)}</p>' if row.detail else ""
                what = (
                    f'<div class="what"><details class="pkg"><summary>{e(row.title)}</summary>'
                    f'<ul class="adv">{members}</ul></details>{detail}</div>'
                )
                meta = [e(finding.repo), e(row.collector), _html_age(row.age)]
            elif row.collapsed:
                repos = ", ".join(_html_link(e(f.repo), f.url) for f in row.findings)
                what = f'<div class="what">{e(row.title)}<p class="repos">{repos}</p></div>'
                meta = [f"<b>{len(row.findings)} repos</b>", e(row.collector), _html_age(row.age)]
            else:
                finding = row.findings[0]
                detail = f'<p class="detail">{e(row.detail)}</p>' if row.detail else ""
                what = f'<div class="what">{_html_link(e(row.title), finding.url)}{detail}</div>'
                meta = [e(finding.repo), e(row.collector), _html_age(row.age)]
            out.append(f'<li class="row">{what}{_html_meta(meta)}</li>')
        out.append("</ul>")
        out.append("</details>" if fold else "</div>")


def render_html(
    facts: Facts,
    diff: Diff,
    brief: Brief,
    spend: SpendSummary,
    prompts: Sequence[ProposedIssue] = (),
) -> str:
    view = _view(facts, diff, brief)
    unchecked = view.unchecked
    sections = {
        "new": bool(view.new),
        "resolved": bool(view.resolved),
        "departed": bool(view.departed),
        "accepted": bool(view.accepted),
        "open": bool(view.persisting),
        "unchecked": bool(unchecked.total),
    }

    out: list[str] = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="color-scheme" content="light dark">',
        '<meta name="referrer" content="no-referrer">',
        _CSP,
        f"<title>muster{SEP}{e(view.owner)}{SEP}{e(view.day)}</title>",
        f"<style>\n{_css()}</style>",
        "</head>",
        "<body>",
        "<main>",
        "<header>",
    ]
    eyebrow = [
        "<b>MUSTER</b>",
        e(view.owner),
        _plural(view.repo_count, "repo"),
        e(view.stamp),
    ]
    if view.deterministic:
        eyebrow.append("deterministic brief, no model used")
    if brief.mode == "carried":
        eyebrow.append("quiet night, analysis from the last agent brief")
    out.append(f'<p class="eyebrow">{SEP.join(eyebrow)}</p>')
    out.append(f"<h1>{e(view.headline)}</h1>")
    if view.summary:
        out.append(f'<p class="summary">{e(view.summary)}</p>')

    out.append('<ul class="stats">')
    for label, count, anchor in _strip(view):
        warn = ' class="warn"' if anchor == "unchecked" and count else ""
        inner = f"<b>{count}</b><span>{label}</span>"
        if sections.get(anchor):
            out.append(f'<li{warn}><a href="#{anchor}">{inner}</a></li>')
        else:
            out.append(f"<li{warn}><div>{inner}</div></li>")
    out.append("</ul>")
    counting = f" {_GROUP_NOTE}" if view.grouped else ""
    out.append(f'<p class="note">{e(_open_line(view))}{counting}</p>')
    out.append("</header>")

    if brief.items:
        out.append('<section id="first"><h2>Do first</h2><ol class="first">')
        for number, item in enumerate(brief.items, 1):
            out.append(
                f'<li><h3><span class="num">{number}.</span> {_badge(item.severity)} '
                f"<span>{e(_short(_clean(item.title), TITLE_CHARS))}</span></h3>"
            )
            if _clean(item.analysis):
                out.append(f"<p>{e(item.analysis)}</p>")
            if _clean(item.action):
                out.append(f'<p class="next"><b>Next:</b> {e(item.action)}</p>')
            refs, more = _item_refs(item, view.by_id)
            if refs:
                links = ", ".join(_ref_text(ref, view.owner, e, _html_link) for ref in refs)
                tail = f", and {more} more" if more else ""
                out.append(f'<p class="refs">Findings: {links}{tail}</p>')
            out.append("</li>")
        out.append("</ol></section>")

    if view.baseline and view.new:
        out.append(
            f'<section id="new"><h2>Baseline: open findings <span class="n">{view.n_new}</span>'
            f'</h2><p class="note">{_BASELINE_NOTE}</p>'
        )
        _html_rows(view.new, out, fold_info=True)
        out.append("</section>")
    elif view.new:
        out.append(
            f'<section id="new"><h2>New since last night <span class="n">{view.n_new}</span></h2>'
        )
        _html_rows(view.new, out, fold_info=False)
        out.append("</section>")

    if view.resolved:
        out.append(
            '<section id="resolved"><h2>Resolved since last night '
            f'<span class="n">{view.n_resolved}</span></h2>'
        )
        _html_rows(view.resolved, out, fold_info=False)
        out.append("</section>")

    if view.departed:
        out.append(
            f'<section id="departed"><h2>Left the fleet <span class="n">{view.n_departed}</span>'
            f'</h2><p class="note">{_DEPARTED_NOTE}</p><ul class="plain">'
        )
        for repo, count, worst in view.departed:
            before, name, after = _departed_line(repo, count, worst)
            link = _html_link(e(name), _repo_url(view.owner, name))
            out.append(f"<li>{before}{link}{after}</li>")
        out.append("</ul></section>")

    if view.persisting:
        out.append(
            f'<section id="open"><h2>Still open <span class="n">{view.n_persisting}</span></h2>'
        )
        _html_rows(view.persisting, out, fold_info=True)
        out.append("</section>")

    if unchecked.total:
        out.append(
            '<section id="unchecked" class="unchecked"><h2>Could not check '
            f'<span class="n">{unchecked.total}</span></h2><p class="note">{_UNCHECKED_NOTE}</p>'
        )
        if unchecked.not_run:
            names = ", ".join(e(name) for name in unchecked.not_run)
            out.append(f"<p><b>Collectors not run this time:</b> {names}</p>")
        if unchecked.errors:
            out.append(f'<h3>Errors <span class="n">{unchecked.error_count}</span></h3>')
            out.append('<ul class="plain">')
            for collector, repos, check, message in unchecked.errors:
                scope = f"{SEP}{e(check)} check only" if check else ""
                where = _where(repos, e)
                out.append(f"<li><b>{e(collector)}{SEP}{where}{scope}</b>: {e(message)}</li>")
            out.append("</ul>")
        if unchecked.unread:
            out.append(
                f'<h3>Unread findings <span class="n">{unchecked.unread_count}</span></h3>'
                f'<p class="note">{_UNREAD_NOTE}</p>'
            )
            _html_rows(unchecked.unread, out, fold_info=False)
        out.append("</section>")

    if view.accepted:
        out.append(
            f'<section id="accepted"><h2>Accepted <span class="n">{view.n_accepted}</span></h2>'
            f'<p class="note">{_ACCEPTED_NOTE}</p><ul class="plain">'
        )
        out += [f"<li><b>{e(match)}</b>: {e(text)}</li>" for match, text in view.accepted]
        out.append("</ul></section>")

    if view.fleet or view.clean:
        out.append(
            f'<section id="fleet" class="fleet"><h2>Fleet <span class="n">'
            f"{_plural(view.repo_count, 'repo')}</span></h2>"
        )
        if view.fleet:
            out.append('<div class="scroll"><table><thead><tr><th scope="col">Repo</th>')
            out.append('<th scope="col">Worst</th>')
            out += [f'<th scope="col">{e(name)}</th>' for name in view.collectors]
            out.append('<th scope="col">Total</th></tr></thead><tbody>')
            for row in view.fleet:
                name = _html_link(e(row.repo), _repo_url(view.owner, row.repo))
                worst = _badge(row.worst) if row.worst else "?"
                cells = [f"<tr><td>{name}</td><td>{worst}</td>"]
                for collector in view.collectors:
                    text = _cell(row, collector, unchecked.fleet_wide)
                    kind = "q" if "?" in text else ("z" if not text else "")
                    cells.append(f'<td class="c {kind}" data-l="{e(collector)}">{text or "0"}</td>')
                cells.append(f'<td class="c" data-l="total">{row.total}</td></tr>')
                out.append("".join(cells))
            out.append("</tbody></table></div>")
            if unchecked.fleet_wide or any(row.unchecked for row in view.fleet):
                out.append(
                    '<p class="legend">? means that collector could not check that repo '
                    "this run.</p>"
                )
        if view.clean:
            out.append(f'<p class="note">{_clean_line(view, e)}</p>')
        out.append("</section>")

    if prompts:
        out.append(
            f'<section id="issues"><h2>Ready to file <span class="n">{len(prompts)}</span></h2>'
            f'<p class="note">{FILE_HINT_HTML}</p><ul>'
        )
        for prompt in prompts:
            covers = "covers " + _plural(len(prompt.finding_ids), "finding")
            out.append(
                f"<li>{_badge(prompt.severity)} <b>{e(prompt.title.removeprefix('Prompt: '))}</b>"
                f'<span class="meta">{e(prompt.repo)}{SEP}{covers}</span></li>'
            )
        out.append("</ul></section>")

    lines, warning, percent = _spend_lines(brief, spend)
    out.append('<section id="spend"><h2>Spend</h2>')
    out.append(f"<p>{e(lines[0])}</p>")
    out.append(f"<p>{e(lines[1])}</p>")
    if percent is not None:
        width = max(0, min(100, percent))
        over = " over" if percent >= 100 else ""
        out.append(f'<div class="bar{over}"><i style="width:{width}%"></i></div>')
    out.append(f"<p>{e(lines[2])}</p>")
    if warning:
        out.append(f'<p><span class="warnline">{e(warning)}</span></p>')
    if brief.notes:
        out.append('<h3>Notes on this run</h3><ul class="plain">')
        out += [f"<li>{e(note)}</li>" for note in brief.notes]
        out.append("</ul>")
    out.append("</section>")

    out.append(f"<footer>Generated by muster from facts collected {e(view.stamp)}.</footer>")
    out += ["</main>", "</body>", "</html>"]
    return "\n".join(out) + "\n"
