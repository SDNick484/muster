"""Command line entry point. Thin: every stage lives in its own module.

Exit codes:

    0  done.
    1  the command could not do what was asked: nothing to render or file
       yet, `report` refused a facts.json that is not the latest run, an
       issue could not be created, or the brief could not be rendered.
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
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path

from muster.config import ALL_COLLECTORS, Config, ConfigError, load_config
from muster.gh import GhCli, GHError
from muster.models import Facts, unit_severity, units

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_NOT_RUN = 2
EXIT_BLIND = 3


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


def _collect(config: Config, now: datetime) -> Facts:
    from muster.collect import run_collectors

    facts = run_collectors(GhCli(config.owner), config, now=now)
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
    _apply_selection(config, args)
    facts = _collect(config, datetime.now(UTC))
    # Not state_dir/facts.json: that one belongs to the last full run's brief.
    path = config.state_dir / "collect" / "facts.json"
    _write(path, json.dumps(facts.to_dict(), indent=1))
    print(_summary_line(facts))
    print(f"wrote {path}")
    return EXIT_OK


def _render(out_dir: Path, facts: Facts, diff, brief, spend, *, dated: bool) -> None:
    from muster.report import render_html, render_markdown

    markdown = render_markdown(facts, diff, brief, spend)
    html = render_html(facts, diff, brief, spend)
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
        return run_triage(facts, diff, config, GhCli(config.owner), use_agent=use_agent)
    except Exception as exc:  # noqa: BLE001 - any failure falls back
        brief = deterministic_brief(facts, diff)
        reason = " ".join(f"{type(exc).__name__}: {exc}".split())[:240]
        brief.notes.insert(1, f"Triage failed ({reason}); this is the deterministic brief.")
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
    from muster.state import State

    partial = _apply_selection(config, args)
    out_dir = config.state_dir / "partial" if partial else config.state_dir
    main_db = config.state_dir / "state.db"
    facts = _collect(config, datetime.now(UTC))
    print(_summary_line(facts))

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
        brief = _triage(facts, diff, config, use_agent=not args.no_agent)
        brief.generated_at = facts.generated_at
        if partial:
            brief.notes.append(_selection_note(args))
            if brief.cost_usd or brief.cost_unknown or main_db.exists():
                ledger = State(main_db)  # one spend ledger, whatever the run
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
            print(
                f"muster: rendering failed ({type(exc).__name__}: {exc}). The brief is in"
                f" {out_dir / 'brief.json'}"
                + ("." if partial else "; `muster report` renders it again."),
                file=sys.stderr,
            )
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
    print(line)
    print(f"brief ({brief.mode}): {brief.headline}")
    for note in brief.notes:
        print(f"  note: {note}")
    if not rendered:
        return EXIT_FAILED
    print(f"wrote {out_dir / 'latest.md'} and latest.html")
    reason = blind_reason(facts)
    if reason:
        print(f"muster: the brief is incomplete: {reason}", file=sys.stderr)
        return EXIT_BLIND
    return EXIT_OK


def cmd_report(config: Config, args: argparse.Namespace) -> int:
    from muster.state import State
    from muster.triage import Brief, deterministic_brief

    facts_path = config.state_dir / "facts.json"
    brief_path = config.state_dir / "brief.json"
    db = config.state_dir / "state.db"
    if not facts_path.exists() or not db.exists():
        print("nothing to render yet: run `muster run` first", file=sys.stderr)
        return EXIT_FAILED
    facts = Facts.from_dict(json.loads(facts_path.read_text()))
    state = State(db)
    try:
        latest = state.latest_run()
        if latest is None:
            print("no recorded run in state.db: run `muster run` first", file=sys.stderr)
            return EXIT_FAILED
        if latest["generated_at"] != facts.generated_at:
            print(
                f"muster: {facts_path} is from {facts.generated_at}, but the latest recorded"
                f" run is {latest['generated_at']}. Rendering one against the other would mix"
                " two runs, so nothing was rendered. Run `muster run` to produce a fresh brief.",
                file=sys.stderr,
            )
            return EXIT_FAILED
        diff = state.last_diff()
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
        spend = _spend_summary(config, facts, state)
        _render(config.state_dir, facts, diff, brief, spend, dated=True)
        state.mark_briefed(facts.generated_at)
    finally:
        state.close()
    print(f"wrote {config.state_dir / 'latest.md'} and latest.html")
    return EXIT_OK


def cmd_file(config: Config, args: argparse.Namespace) -> int:
    from muster.issues import file_issues, plan_issues
    from muster.triage import Brief

    brief_path = config.state_dir / "brief.json"
    if not brief_path.exists():
        print("no brief yet: run `muster run` first", file=sys.stderr)
        return EXIT_FAILED
    brief = Brief.from_dict(json.loads(brief_path.read_text()))
    planned = plan_issues(brief, GhCli(config.owner))
    if not planned:
        print("the last brief proposed no issues")
        return EXIT_OK
    wanted = sum(1 for issue in planned if not issue.existing_url)
    urls = file_issues(planned, config.owner, yes=args.yes)
    for url in urls:
        print(url)
    if not args.yes:
        print("dry run: nothing was created. Re-run with --yes to file these.")
        return EXIT_OK
    if len(urls) < wanted:
        print(f"muster: created {len(urls)} of {wanted} issues", file=sys.stderr)
        return EXIT_FAILED
    return EXIT_OK


def cmd_spend(config: Config, args: argparse.Namespace) -> int:
    from muster.state import State

    state = State(config.state_dir / "state.db")
    try:
        summary = state.spend_summary(datetime.now(UTC), config.monthly_budget_usd)
        rows = state.spend_rows()
    finally:
        state.close()
    print(
        f"{summary.month}: ${summary.month_to_date_usd:.2f} of ${summary.monthly_budget_usd:.2f}"
        f" over {summary.runs_this_month} runs, projected ${summary.projected_month_usd:.2f}"
    )
    for row in rows:
        print(
            f"  {row['at'][:16]}  {row['kind']:<16} {row['model']:<20}"
            f" ${row['cost_usd']:.4f}  {row['input_tokens']:>8} in {row['output_tokens']:>7} out"
            f"  {row['turns']} turns"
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

    p = sub.add_parser("collect", help="gather facts, write collect/facts.json")
    selection(p)
    p.set_defaults(func=cmd_collect)

    p = sub.add_parser("run", help="collect, record, triage, and write the brief")
    selection(p)
    p.add_argument("--no-agent", action="store_true", help="deterministic brief, no model")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("report", help="re-render the last full run")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("file", help="plan proposed issues; create them with --yes")
    p.add_argument("--yes", action="store_true", help="actually create the issues")
    p.set_defaults(func=cmd_file)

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
        print(f"muster: {exc}", file=sys.stderr)
        return EXIT_NOT_RUN
    except sqlite3.OperationalError as exc:
        if "locked" not in str(exc) and "busy" not in str(exc):
            raise
        print(
            "muster: another muster run is in progress (the state database is locked);"
            " nothing was recorded",
            file=sys.stderr,
        )
        return EXIT_NOT_RUN


if __name__ == "__main__":
    sys.exit(main())
