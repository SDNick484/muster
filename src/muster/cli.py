"""Command line entry point. Thin: every stage lives in its own module.

Exit codes:

    0  done.
    1  the command could not do what was asked: nothing to render or file
       yet, `report` refused a facts.json that is not the latest run, an
       issue could not be created, `file` blocked a drafted issue (it names
       a private repo, or issues are off in its repo), `file --yes` was given
       no plan digest or one that no longer matches, or the brief could not be rendered.
    2  the run could not start or could not be recorded: bad config, the
       repo list could not be read, a repo named with --repo is not in the
       fleet, the state database is locked or newer than this run. Nothing
       was recorded.
    3  `run` wrote a brief, but it is blind: at least one collector failed
       for the whole fleet, or nothing at all could be read. The brief says
       what was not checked.

Where things go, under `state_dir`:

    full run     facts.json, brief.json, latest.md, latest.html,
                 briefs/YYYY-MM-DD.{md,html}, state.db
    partial run  (--only / --repo) partial/{facts.json, brief.json,
                 latest.md, latest.html, state.db}; the files above are
                 left alone, except that model spend goes in the one ledger
    collect      collect/facts.json
"""

from __future__ import annotations

import argparse
import json
import shlex
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path

from muster.config import ALL_COLLECTORS, Config, ConfigError, load_config
from muster.gh import GhCli, GHError, Pacer
from muster.models import SEVERITIES, Facts, unit_severity, units
from muster.prompts import DEFAULT_MIN_SEVERITY
from muster.text import log_line

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_NOT_RUN = 2
EXIT_BLIND = 3


def _out(text: str, *, keep_spacing: bool = False) -> None:
    """Print one line. Everything the CLI prints goes through here or _err:
    headlines, notes, and error messages can carry text from a repository or
    from the agent, and the nightly job's log is read by the Actions runner,
    which would act on a line starting `::error` or `::add-mask::`."""
    print(log_line(text, keep_spacing=keep_spacing))


def _err(text: str) -> None:
    print(log_line(text), file=sys.stderr)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text)
    tmp.replace(path)


def _apply_selection(config: Config, args: argparse.Namespace) -> bool:
    """Apply --only and --repo. True when the run is a partial one."""
    partial = False
    if getattr(args, "only", None):
        names = [n.strip() for n in args.only.split(",") if n.strip()]
        bad = [n for n in names if n not in ALL_COLLECTORS]
        if bad:
            raise ConfigError(f"unknown collectors: {', '.join(bad)}")
        config.collectors = names
        partial = True
    if getattr(args, "repo", None):
        config.include = list(args.repo)
        partial = True
    return partial


def _pace(config: Config, args: argparse.Namespace, partial: bool) -> int:
    """Requests per hour for the collectors. A full run uses the configured
    pace; a partial look is a handful of requests and runs unspaced. --pace
    overrides either. The reserve applies in every case."""
    asked = getattr(args, "pace", None)
    if asked is not None:
        if asked < 0:
            raise ConfigError("--pace must be 0 (no spacing) or a positive number")
        return asked
    return 0 if partial else max(0, config.github_calls_per_hour)


def _gh(config: Config, calls_per_hour: int = 0) -> GhCli:
    """A GitHub reader that honours the reserve, spaced when asked."""
    gh = GhCli(config.owner)
    gh.pacer = Pacer(calls_per_hour, config.github_reserve)
    return gh


def _collect(config: Config, now: datetime, calls_per_hour: int = 0) -> Facts:
    from muster.collect import run_collectors

    if calls_per_hour:
        _out(
            f"pacing GitHub requests at {calls_per_hour} an hour, keeping {config.github_reserve}"
            " in reserve; a full run takes a while (--pace 0 to go flat out)"
        )
    facts = run_collectors(_gh(config, calls_per_hour), config, now=now)
    if not facts.repos:
        raise ConfigError(
            f"no repos to check: {config.owner} has none that this token can see and the"
            " selection rules keep"
        )
    return facts


def _summary_line(facts: Facts) -> str:
    # Counted as the brief counts: one package's advisories in a repo are one.
    grouped = units(facts.findings)
    counts: dict[str, int] = {}
    for unit in grouped:
        severity = unit_severity(unit)
        counts[severity] = counts.get(severity, 0) + 1
    parts = [f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if s in counts]
    line = (
        f"{len(facts.repos)} repo{'' if len(facts.repos) == 1 else 's'},"
        f" {len(grouped)} finding{'' if len(grouped) == 1 else 's'}"
    )
    if parts:
        line += f" ({', '.join(parts)})"
    if len(grouped) != len(facts.findings):
        line += f", from {len(facts.findings)} before grouping advisories by package"
    if facts.errors:
        line += f", {len(facts.errors)} could not be checked"
    return line


def blind_reason(facts: Facts) -> str | None:
    """Why this run's brief cannot be trusted as a view of the fleet, if so.

    Either a collector failed outright for every repo, or the run came back
    with no findings and an error against every collector on every repo (a
    dead token, an exhausted rate limit).
    """
    whole = sorted({e.collector for e in facts.errors if e.repo is None and e.check is None})
    if whole:
        return f"could not check any repo: {', '.join(whole)}"
    if not facts.collectors_run:
        return "no collector ran"
    failed = {(e.collector, e.repo) for e in facts.errors}
    if not facts.findings and all(
        (collector, repo.name) in failed or (collector, None) in failed
        for collector in facts.collectors_run
        for repo in facts.repos
    ):
        return "nothing could be read: every collector failed on every repo"
    return None


def cmd_collect(config: Config, args: argparse.Namespace) -> int:
    partial = _apply_selection(config, args)
    facts = _collect(config, datetime.now(UTC), _pace(config, args, partial))
    # Not state_dir/facts.json: that one belongs to the last full run's brief.
    path = config.state_dir / "collect" / "facts.json"
    _write(path, json.dumps(facts.to_dict(), indent=1))
    _out(_summary_line(facts))
    _out(f"wrote {path}")
    return EXIT_OK


def _render(out_dir: Path, facts: Facts, diff, brief, spend, *, dated: bool) -> None:
    from muster.prompts import draft
    from muster.report import render_html, render_markdown

    # `muster file` reads the last full run, so a partial brief offers nothing.
    prompts = draft(facts) if dated else []
    markdown = render_markdown(facts, diff, brief, spend, prompts)
    html = render_html(facts, diff, brief, spend, prompts)
    targets = [(out_dir / "latest.md", markdown), (out_dir / "latest.html", html)]
    if dated:
        day = facts.generated_at[:10]
        targets += [
            (out_dir / "briefs" / f"{day}.md", markdown),
            (out_dir / "briefs" / f"{day}.html", html),
        ]
    for path, text in targets:
        _write(path, text)


def _spend_summary(config: Config, facts: Facts, ledger):
    # Spend is shown as of the run being rendered, not as of the re-render.
    return ledger.spend_summary(datetime.fromisoformat(facts.generated_at), config.monthly_budget_usd)


def _triage(facts: Facts, diff, config: Config, *, use_agent: bool):
    """The brief for this run. Never raises: by now the run is recorded, and
    a crash here would leave it without a brief."""
    from muster.triage import deterministic_brief, run_triage

    try:
        return run_triage(facts, diff, config, _gh(config), use_agent=use_agent)
    except Exception as exc:  # noqa: BLE001 - any failure falls back
        brief = deterministic_brief(facts, diff)
        reason = " ".join(f"{type(exc).__name__}: {exc}".split())[:240]
        brief.notes.insert(1, f"Triage failed ({reason}); this is the deterministic brief.")
        return brief


def _brief(facts: Facts, diff, config: Config, args: argparse.Namespace, history, spent: float):
    """The agent's brief, its last one carried forward, or the deterministic
    one. `history` is the State holding the last agent brief, None for a
    partial run, which asked for a look and gets one if the budget allows."""
    from muster import gate

    if args.no_agent:
        return _triage(facts, diff, config, use_agent=False)
    last = None
    try:
        stored = history.agent_brief() if history is not None else None
        last = gate.AgentBrief(*stored) if stored else None
        decision = gate.decide(facts, diff, config, last, spent, force=args.agent)
    except Exception as exc:  # noqa: BLE001 - an unreadable record is replaced by the next one
        _err(f"muster: could not read the last agent brief ({type(exc).__name__}: {exc})")
        decision = gate.decide(facts, diff, config, None, spent)
    if decision.what == gate.CARRY:
        try:
            brief = gate.carry(facts, diff, last, config)
        except Exception as exc:  # noqa: BLE001 - free fallback: never pay for this every night
            decision = gate.Decision(
                gate.SKIP,
                f"nothing is new, and its last brief could not be used ({type(exc).__name__})",
            )
        else:
            if decision.reason != "nothing new":
                brief.notes.insert(1, f"Its brief was due a refresh, but {decision.reason}.")
            return brief
    if decision.what == gate.SKIP:
        brief = _triage(facts, diff, config, use_agent=False)
        brief.notes.insert(1, f"The agent did not run: {decision.reason}.")
        return brief
    _out(f"running the agent: {decision.reason}")
    brief = _triage(facts, diff, config, use_agent=True)
    if history is not None and brief.mode == "agent":
        kept = gate.remember(facts, diff, brief)
        history.save_agent_brief(kept.at, kept.covered, kept.brief)
    return brief


def _selection_note(args: argparse.Namespace) -> str:
    chosen = []
    if getattr(args, "only", None):
        chosen.append(f"--only {args.only}")
    if getattr(args, "repo", None):
        chosen.append("--repo " + " --repo ".join(args.repo))
    return (
        f"Partial run ({' '.join(chosen)}): it is not part of the nightly history, so nothing"
        " here is compared with an earlier run and nothing was marked resolved."
    )


def cmd_run(config: Config, args: argparse.Namespace) -> int:
    from muster.accept import apply
    from muster.state import State

    partial = _apply_selection(config, args)
    out_dir = config.state_dir / "partial" if partial else config.state_dir
    main_db = config.state_dir / "state.db"
    facts = _collect(config, datetime.now(UTC), _pace(config, args, partial))
    _out(_summary_line(facts))

    db = out_dir / "state.db"
    if partial:
        # A partial run must not resolve what it did not look at, so it gets
        # a scratch database, fresh every time, instead of the real history.
        for leftover in (db, Path(f"{db}-wal"), Path(f"{db}-shm")):
            leftover.unlink(missing_ok=True)
    state = State(db)
    ledger = state
    rendered = True
    try:
        # Recorded as not yet briefed. If anything below dies, the next run
        # reports against the last run that did get a brief, so what is new
        # tonight is still new then.
        diff = state.record_run(facts, briefed=False)
        _write(out_dir / "facts.json", json.dumps(facts.to_dict(), indent=1))
        # Everything is recorded; from here on, only what is not accepted.
        everything = facts
        facts, diff, rule_notes = apply(facts, diff, config.accept_rules())
        if partial and main_db.exists():
            ledger = State(main_db)  # one spend ledger, whatever the run
        spent = ledger.committed_usd(
            datetime.fromisoformat(facts.generated_at), config.run_budget_usd
        )
        brief = _brief(facts, diff, config, args, None if partial else state, spent)
        brief.generated_at = facts.generated_at
        # A partial look says nothing about whether a rule is still needed.
        if partial:
            brief.notes.append(_selection_note(args))
            if (brief.cost_usd or brief.cost_unknown) and ledger is state:
                ledger = State(main_db)
        else:
            brief.notes += rule_notes
        if brief.cost_usd or brief.cost_unknown:
            # An attempt whose cost never arrived still gets a row, at zero
            # and marked, so the gap in the ledger can be seen.
            kind = "triage-partial" if partial else "triage"
            ledger.record_spend(
                at=facts.generated_at,
                kind=kind + ("-unpriced" if brief.cost_unknown else ""),
                model=brief.model or config.model,
                cost_usd=brief.cost_usd or 0.0,
                input_tokens=brief.input_tokens,
                output_tokens=brief.output_tokens,
                turns=brief.turns,
            )
        _write(out_dir / "brief.json", json.dumps(brief.to_dict(), indent=1))
        try:
            spend = _spend_summary(config, facts, ledger)
            _render(out_dir, facts, diff, brief, spend, dated=not partial)
        except Exception as exc:  # noqa: BLE001 - brief.json is already safe
            rendered = False
            _err(
                f"muster: rendering failed ({type(exc).__name__}: {exc}). The brief is in"
                f" {out_dir / 'brief.json'}"
                + ("." if partial else "; `muster report` renders it again."))
        else:
            state.mark_briefed(facts.generated_at)
    finally:
        if ledger is not state:
            ledger.close()
        state.close()

    new, resolved, still, unread, departed = (
        len(units(group))
        for group in (diff.new, diff.resolved, diff.persisting, diff.unread, diff.departed)
    )
    line = f"{new} new, {resolved} resolved, {still} still open"
    line += f", {unread} unread (known findings that could not be re-checked)"
    if departed:
        line += f", {departed} closed because their repo left the fleet"
    if diff.accepted:
        line += f", {sum(row.count for row in diff.accepted)} accepted and not shown"
    _out(line)
    _out(f"brief ({brief.mode}): {brief.headline}")
    for note in brief.notes:
        _out(f"  note: {note}", keep_spacing=True)
    if not rendered:
        return EXIT_FAILED
    _out(f"wrote {out_dir / 'latest.md'} and latest.html")
    reason = blind_reason(everything)
    if reason:
        _err(f"muster: the brief is incomplete: {reason}")
        return EXIT_BLIND
    return EXIT_OK


def cmd_report(config: Config, args: argparse.Namespace) -> int:
    from muster.accept import apply
    from muster.state import State
    from muster.triage import Brief, deterministic_brief

    facts_path = config.state_dir / "facts.json"
    brief_path = config.state_dir / "brief.json"
    db = config.state_dir / "state.db"
    if not facts_path.exists() or not db.exists():
        _err("nothing to render yet: run `muster run` first")
        return EXIT_FAILED
    facts = Facts.from_dict(json.loads(facts_path.read_text()))
    state = State(db)
    try:
        latest = state.latest_run()
        if latest is None:
            _err("no recorded run in state.db: run `muster run` first")
            return EXIT_FAILED
        if latest["generated_at"] != facts.generated_at:
            _err(
                f"muster: {facts_path} is from {facts.generated_at}, but the latest recorded"
                f" run is {latest['generated_at']}. Rendering one against the other would mix"
                " two runs, so nothing was rendered. Run `muster run` to produce a fresh brief.")
            return EXIT_FAILED
        # With the rules as they are now, so a new one can be tried out.
        facts, diff, _ = apply(facts, state.last_diff(), config.accept_rules())
        brief = None
        try:
            stored = Brief.from_dict(json.loads(brief_path.read_text()))
            if stored.generated_at == facts.generated_at:
                brief = stored
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        if brief is None:
            # The run was recorded but its brief never reached the disk.
            brief = deterministic_brief(facts, diff)
            brief.generated_at = facts.generated_at
            brief.notes.insert(
                1,
                "The run was interrupted before its brief was written; this deterministic"
                " brief was rebuilt from the recorded run.",
            )
            _write(brief_path, json.dumps(brief.to_dict(), indent=1))
        shown = {finding.id for finding in [*facts.findings, *diff.unread]}
        brief.items = [
            item for item in brief.items if not item.finding_ids or shown & {*item.finding_ids}
        ]
        spend = _spend_summary(config, facts, state)
        _render(config.state_dir, facts, diff, brief, spend, dated=True)
        state.mark_briefed(facts.generated_at)
    finally:
        state.close()
    _out(f"wrote {config.state_dir / 'latest.md'} and latest.html")
    return EXIT_OK


def cmd_file(config: Config, args: argparse.Namespace) -> int:
    from muster.accept import Rule, covering
    from muster.issues import file_issues, plan_digest, plan_issues
    from muster.prompts import draft

    if args.yes and not args.plan:
        _err(
            "muster: --yes needs --plan <digest>. Run `muster file` first, read what it would"
            " create, and pass the digest it prints. Nothing was created."
        )
        return EXIT_FAILED
    # The facts are read once. What is printed, what the digest covers, and
    # what is created all come from this one in-memory plan.
    try:
        facts = Facts.from_dict(json.loads((config.state_dir / "facts.json").read_text()))
    except FileNotFoundError:
        _err("nothing to file yet: run `muster run` first")
        return EXIT_FAILED
    today = datetime.now(UTC).date()
    rules = [rule for rule in config.accept_rules() if not rule.expired(today)]
    wanted = Rule(args.match or "*", "")
    facts.findings = [
        f for f in facts.findings if wanted.matches(f) and covering(f, rules) is None
    ]
    drafts = draft(facts, args.min_severity)
    if not drafts:
        _out(
            f"nothing to file: no finding of {facts.generated_at[:10]} that a pull request can"
            f" fix is {args.min_severity} or worse"
            + (f" and matches {args.match}" if args.match else "")
        )
        return EXIT_OK
    planned = plan_issues(
        drafts,
        _gh(config),
        facts.repos,
        allow_private_mentions=args.allow_private_mentions,
    )
    digest = plan_digest(planned, config.owner)
    to_create = sum(1 for issue in planned if issue.to_create)
    blocked = sum(1 for issue in planned if issue.blocked and not issue.existing_url)
    skipped = len(planned) - to_create - blocked
    if args.yes and args.plan.strip().lower() != digest:
        _err(
            f"muster: the plan is {digest}, not {args.plan}: what would be filed now is not"
            " what that dry run showed (a newer run replaced the findings, an issue was opened"
            " or closed, or the arguments differ). Nothing was created. Run `muster file` again"
            " and read the new plan."
        )
        return EXIT_FAILED
    _out(f"from the run of {facts.generated_at[:16]}")
    urls = file_issues(planned, config.owner, yes=args.yes)
    for url in urls:
        _out(url)
    if blocked:
        _err(
            f"muster: {blocked} issue{'' if blocked == 1 else 's'} blocked and not filed; the"
            " reasons are above"
        )
    if not args.yes:
        _out(f"plan {digest}: {to_create} to create, {blocked} blocked, {skipped} skipped")
        if to_create:
            command = ["muster", "file"]
            if args.match:
                command.append(args.match)
            if args.min_severity != DEFAULT_MIN_SEVERITY:
                command += ["--min-severity", args.min_severity]
            command += ["--yes", "--plan", digest]
            if args.allow_private_mentions:
                command.append("--allow-private-mentions")
            _out(
                "dry run: nothing was created. To file exactly what is shown above:"
                f" {shlex.join(command)}"
            )
        else:
            _out("dry run: nothing was created, and nothing would be.")
        return EXIT_FAILED if blocked else EXIT_OK
    if len(urls) < to_create:
        _err(f"muster: created {len(urls)} of {to_create} issues")
        return EXIT_FAILED
    return EXIT_FAILED if blocked else EXIT_OK


def cmd_list(config: Config, args: argparse.Namespace) -> int:
    from muster.accept import Rule, covering

    try:
        facts = Facts.from_dict(json.loads((config.state_dir / "facts.json").read_text()))
    except FileNotFoundError:
        _err("nothing to list yet: run `muster run` first")
        return EXIT_FAILED
    today = datetime.fromisoformat(facts.generated_at).date()
    rules = [rule for rule in config.accept_rules() if not rule.expired(today)]
    wanted = Rule(args.match or "*", "")
    for finding in facts.findings:
        if not wanted.matches(finding):
            continue
        held = covering(finding, rules)
        line = f"{finding.severity:<8} {finding.id}  {finding.title}"
        _out(line + ("  [accepted]" if held else ""), keep_spacing=True)
    return EXIT_OK


def cmd_spend(config: Config, args: argparse.Namespace) -> int:
    from muster.state import State

    state = State(config.state_dir / "state.db")
    try:
        summary = state.spend_summary(datetime.now(UTC), config.monthly_budget_usd)
        rows = state.spend_rows()
    finally:
        state.close()
    _out(
        f"{summary.month}: ${summary.month_to_date_usd:.2f} of ${summary.monthly_budget_usd:.2f}"
        f" over {summary.runs_this_month} runs, projected ${summary.projected_month_usd:.2f}"
    )
    for row in rows:
        _out(
            f"  {row['at'][:16]}  {row['kind']:<16} {row['model']:<20}"
            f" ${row['cost_usd']:.4f}  {row['input_tokens']:>8} in {row['output_tokens']:>7} out"
            f"  {row['turns']} turns",
            keep_spacing=True,
        )
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="muster", description="Nightly roll call for a fleet of GitHub repos."
    )
    parser.add_argument("-c", "--config", help="path to muster.yaml")
    sub = parser.add_subparsers(dest="command", required=True)

    def selection(p: argparse.ArgumentParser) -> None:
        p.add_argument("--only", help="comma-separated collectors to run")
        p.add_argument("--repo", action="append", help="limit to this repo (repeatable)")
        p.add_argument(
            "--pace",
            type=int,
            metavar="N",
            help="GitHub requests per hour for this run (0 = no spacing);"
            " default: github_calls_per_hour for a full run, 0 for a partial one",
        )

    p = sub.add_parser("collect", help="gather facts, write collect/facts.json")
    selection(p)
    p.set_defaults(func=cmd_collect)

    p = sub.add_parser("run", help="collect, record, triage, and write the brief")
    selection(p)
    which = p.add_mutually_exclusive_group()
    which.add_argument("--no-agent", action="store_true", help="deterministic brief, no model")
    which.add_argument(
        "--agent",
        action="store_true",
        help="run the agent even when nothing is new (the monthly budget still applies)",
    )
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("report", help="re-render the last full run")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("file", help="draft prompt issues from findings; create with --yes --plan")
    p.add_argument("match", nargs="?", help="only findings whose id matches, as in `muster list`")
    p.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default=DEFAULT_MIN_SEVERITY,
        help="leave out prompts for anything milder (default: %(default)s)",
    )
    p.add_argument(
        "--yes", action="store_true", help="actually create the issues; needs --plan"
    )
    p.add_argument(
        "--plan",
        metavar="DIGEST",
        help="the digest printed by the dry run; --yes refuses if the plan has changed since",
    )
    p.add_argument(
        "--allow-private-mentions",
        action="store_true",
        help="file issues on public repos even when their text names a private repo",
    )
    p.set_defaults(func=cmd_file)

    p = sub.add_parser("list", help="finding ids of the last full run, for accept rules")
    p.add_argument("match", nargs="?", help="only ids matching this, as in an accept rule")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("spend", help="show the spend ledger")
    p.set_defaults(func=cmd_spend)
    return parser


def main(argv: list[str] | None = None) -> int:
    from muster.state import StateError

    args = build_parser().parse_args(argv)
    try:
        config = load_config(args.config)
        return args.func(config, args)
    except (ConfigError, GHError, StateError) as exc:
        _err(f"muster: {exc}")
        return EXIT_NOT_RUN
    except sqlite3.OperationalError as exc:
        if "locked" not in str(exc) and "busy" not in str(exc):
            raise
        _err(
            "muster: another muster run is in progress (the state database is locked);"
            " nothing was recorded")
        return EXIT_NOT_RUN


if __name__ == "__main__":
    sys.exit(main())
