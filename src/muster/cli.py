"""Command line entry point. Thin: every stage lives in its own module."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from muster.config import ALL_COLLECTORS, Config, ConfigError, load_config
from muster.gh import GhCli, GHError
from muster.models import Facts


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text)
    tmp.replace(path)


def _apply_selection(config: Config, args: argparse.Namespace) -> None:
    if getattr(args, "only", None):
        names = [n.strip() for n in args.only.split(",") if n.strip()]
        bad = [n for n in names if n not in ALL_COLLECTORS]
        if bad:
            raise ConfigError(f"unknown collectors: {', '.join(bad)}")
        config.collectors = names
    if getattr(args, "repo", None):
        config.include = list(args.repo)


def _collect(config: Config, now: datetime) -> Facts:
    from muster.collect import run_collectors

    facts = run_collectors(GhCli(config.owner), config, now=now)
    _write(config.state_dir / "facts.json", json.dumps(facts.to_dict(), indent=1))
    return facts


def _summary_line(facts: Facts) -> str:
    counts: dict[str, int] = {}
    for finding in facts.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    parts = [f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if s in counts]
    line = f"{len(facts.repos)} repos, {len(facts.findings)} findings"
    if parts:
        line += f" ({', '.join(parts)})"
    if facts.errors:
        line += f", {len(facts.errors)} could not be checked"
    return line


def cmd_collect(config: Config, args: argparse.Namespace) -> int:
    _apply_selection(config, args)
    facts = _collect(config, datetime.now(UTC))
    print(_summary_line(facts))
    print(f"wrote {config.state_dir / 'facts.json'}")
    return 0


def _render(config: Config, facts: Facts, diff, brief, now: datetime, state) -> None:
    from muster.report import render_html, render_markdown

    # Spend is shown as of the run being rendered, not as of the re-render.
    as_of = datetime.fromisoformat(facts.generated_at)
    spend = state.spend_summary(as_of, config.monthly_budget_usd)
    markdown = render_markdown(facts, diff, brief, spend)
    html = render_html(facts, diff, brief, spend)
    day = facts.generated_at[:10]
    for path, text in (
        (config.state_dir / "briefs" / f"{day}.md", markdown),
        (config.state_dir / "briefs" / f"{day}.html", html),
        (config.state_dir / "latest.md", markdown),
        (config.state_dir / "latest.html", html),
    ):
        _write(path, text)


def cmd_run(config: Config, args: argparse.Namespace) -> int:
    from muster.state import State
    from muster.triage import run_triage

    _apply_selection(config, args)
    partial = bool(getattr(args, "only", None) or getattr(args, "repo", None))
    now = datetime.now(UTC)
    facts = _collect(config, now)
    print(_summary_line(facts))

    # A partial run must not resolve what it did not look at, so it gets a
    # scratch database instead of the real history.
    db = config.state_dir / ("partial.db" if partial else "state.db")
    if partial and db.exists():
        db.unlink()
    state = State(db)
    try:
        diff = state.record_run(facts)
        brief = run_triage(facts, diff, config, GhCli(config.owner), use_agent=not args.no_agent)
        if brief.cost_usd:
            state.record_spend(
                at=facts.generated_at,
                kind="triage",
                model=brief.model or config.model,
                cost_usd=brief.cost_usd,
                input_tokens=brief.input_tokens,
                output_tokens=brief.output_tokens,
                turns=brief.turns,
            )
        _write(config.state_dir / "brief.json", json.dumps(brief.to_dict(), indent=1))
        _render(config, facts, diff, brief, now, state)
    finally:
        state.close()

    print(f"{len(diff.new)} new, {len(diff.resolved)} resolved, {len(diff.persisting)} still open")
    print(f"brief ({brief.mode}): {brief.headline}")
    for note in brief.notes:
        print(f"  note: {note}")
    print(f"wrote {config.state_dir / 'latest.md'} and latest.html")
    return 0


def cmd_report(config: Config, args: argparse.Namespace) -> int:
    from muster.state import State
    from muster.triage import Brief

    facts_path = config.state_dir / "facts.json"
    brief_path = config.state_dir / "brief.json"
    if not facts_path.exists() or not brief_path.exists():
        print("nothing to render yet: run `muster run` first", file=sys.stderr)
        return 1
    facts = Facts.from_dict(json.loads(facts_path.read_text()))
    brief = Brief.from_dict(json.loads(brief_path.read_text()))
    state = State(config.state_dir / "state.db")
    try:
        diff = state.last_diff()
        if diff is None:
            print("no recorded run in state.db: run `muster run` first", file=sys.stderr)
            return 1
        _render(config, facts, diff, brief, datetime.now(UTC), state)
    finally:
        state.close()
    print(f"wrote {config.state_dir / 'latest.md'} and latest.html")
    return 0


def cmd_file(config: Config, args: argparse.Namespace) -> int:
    from muster.issues import file_issues, plan_issues
    from muster.triage import Brief

    brief_path = config.state_dir / "brief.json"
    if not brief_path.exists():
        print("no brief yet: run `muster run` first", file=sys.stderr)
        return 1
    brief = Brief.from_dict(json.loads(brief_path.read_text()))
    planned = plan_issues(brief, GhCli(config.owner))
    if not planned:
        print("the last brief proposed no issues")
        return 0
    urls = file_issues(planned, config.owner, yes=args.yes)
    for url in urls:
        print(url)
    if not args.yes:
        print("dry run: nothing was created. Re-run with --yes to file these.")
    return 0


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
            f"  {row['at'][:16]}  {row['kind']:<8} {row['model']:<20}"
            f" ${row['cost_usd']:.4f}  {row['input_tokens']:>8} in {row['output_tokens']:>7} out"
            f"  {row['turns']} turns"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="muster", description=__doc__)
    parser.add_argument("-c", "--config", help="path to muster.yaml")
    sub = parser.add_subparsers(dest="command", required=True)

    def selection(p: argparse.ArgumentParser) -> None:
        p.add_argument("--only", help="comma-separated collectors to run")
        p.add_argument("--repo", action="append", help="limit to this repo (repeatable)")

    p = sub.add_parser("collect", help="gather facts, write facts.json")
    selection(p)
    p.set_defaults(func=cmd_collect)

    p = sub.add_parser("run", help="collect, record, triage, and write the brief")
    selection(p)
    p.add_argument("--no-agent", action="store_true", help="deterministic brief, no model")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("report", help="re-render the last run")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("file", help="plan proposed issues; create them with --yes")
    p.add_argument("--yes", action="store_true", help="actually create the issues")
    p.set_defaults(func=cmd_file)

    p = sub.add_parser("spend", help="show the spend ledger")
    p.set_defaults(func=cmd_spend)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = load_config(args.config)
        return args.func(config, args)
    except (ConfigError, GHError) as exc:
        print(f"muster: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
