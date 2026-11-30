"""ci collector: default-branch workflow health.

For every repo it reads the workflow list and the most recent runs on the
default branch (two API calls; a few more only when a workflow has no run in
that window), groups the runs by workflow, and emits:

  red:<workflow>       high    The latest completed run of the workflow on the
                               default branch failed. Detail and evidence say
                               since when and for how many runs in a row.
  flaky:<workflow>     low     In the last `ci_flaky_days` the workflow either
                               passed only on a re-run attempt, or both failed
                               and passed on the same commit. Medium once the
                               number of such events reaches
                               `ci_flaky_medium_events`. Not emitted while the
                               workflow is red; the red finding carries the
                               flaky evidence instead.
  disabled:<workflow>  low     GitHub disabled a scheduled workflow because
                               the repo saw no activity for 60 days.

<workflow> is the workflow file path without the `.github/workflows/` prefix
(for example `ci.yml`), which is stable for as long as the file exists. Run
ids, SHAs, dates, and counts live in evidence and detail, never in the key.

Run ids in evidence are there to be looked at. `red:` carries `run_id` and
`html_url` of the failing run that decided the verdict (never a newer
cancelled or still-running one). Flaky evidence carries `failing_runs`: for
each flaky event the most recent failing run involved, as run_id, html_url,
event, created_at, and kind, newest first, at most FLAKY_RUNS_CAP entries.
For kind `mixed_result` that is the latest failing run on the commit; for
`passed_on_rerun` it is the run that was re-run, whose earlier attempt
failed (the id is the same for every attempt of a run).

Rules:
  - Runs triggered by pull requests are ignored, even when the PR's head
    branch happens to share the default branch's name (forks do that).
  - Cancelled, skipped, neutral, and still-running runs say nothing about red
    or green and are skipped when looking for the latest verdict.
  - Workflows that are disabled (manually or otherwise) or deleted get no red
    or flaky finding.
  - A repo with Actions disabled, no workflows, or an API that answers 403 or
    404 is "not available": no findings and no error. Rate limiting (403 or
    429 with a rate limit message) and everything else is reported through
    ctx.error for that repo.

Thresholds (ctx.threshold):
  ci_flaky_days            14   Look-back window for flakiness, in days.
  ci_flaky_min_events      1    Flaky events needed before a finding is made.
  ci_flaky_medium_events   4    Flaky events at which the finding is medium.
  ci_runs_window           100  Recent default-branch runs read per repo
                                (one page, at most 100).
  ci_max_extra_workflows   4    When the window is full, how many active
                                workflows absent from it get their own
                                one-call look-up.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

from muster.collectors import Context
from muster.gh import GHError
from muster.models import Finding, Repo

NAME = "ci"

_FAILING = frozenset({"failure", "timed_out", "startup_failure"})
_PR_EVENTS = frozenset({"pull_request", "pull_request_target", "merge_group"})
_WORKFLOW_PREFIX = ".github/workflows/"
FLAKY_RUNS_CAP = 5  # failing runs listed in flaky evidence, newest first


def _parse(stamp: Any) -> datetime | None:
    if not isinstance(stamp, str) or not stamp:
        return None
    try:
        parsed = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _unavailable(exc: GHError) -> bool:
    """403/404 mean the resource is not there for us; rate limits do not."""
    if exc.status == 404:
        return True
    if exc.status == 403:
        return "rate limit" not in str(exc).lower()
    return False


def _items(data: Any, field: str) -> list[dict[str, Any]]:
    """Unwrap {"total_count": n, field: [...]}; tolerate a bare list or null."""
    if isinstance(data, dict):
        data = data.get(field)
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def _workflow_key(workflow: dict[str, Any]) -> str:
    path = str(workflow.get("path") or "").removeprefix(_WORKFLOW_PREFIX)
    return path or str(workflow.get("id"))


def _run_time(run: dict[str, Any]) -> datetime | None:
    return _parse(run.get("run_started_at")) or _parse(run.get("created_at"))


def _day(when: datetime | None) -> str:
    return when.date().isoformat() if when else "an unknown date"


def _verdict(run: dict[str, Any]) -> str | None:
    """Return "red", "green", or None when the run decides nothing."""
    if run.get("status") != "completed":
        return None
    conclusion = run.get("conclusion")
    if conclusion == "success":
        return "green"
    if conclusion in _FAILING:
        return "red"
    return None


def _recency(run: dict[str, Any]) -> tuple[str, int]:
    run_id = run.get("id")
    return (str(run.get("created_at") or ""), run_id if isinstance(run_id, int) else 0)


def _failing_run(run: dict[str, Any], kind: str) -> dict[str, Any]:
    return {
        "run_id": run.get("id"),
        "html_url": run.get("html_url"),
        "event": run.get("event"),
        "created_at": run.get("created_at"),
        "kind": kind,
    }


def _flaky_evidence(runs: list[dict[str, Any]], since: datetime) -> dict[str, Any]:
    reruns: list[dict[str, Any]] = []
    by_sha: dict[str, dict[str, set[str]]] = {}
    last_red: dict[str, dict[str, Any]] = {}  # sha -> its most recent failing run
    involved: list[tuple[tuple[str, int], dict[str, Any]]] = []
    for run in runs:
        when = _run_time(run)
        verdict = _verdict(run)
        if verdict is None or when is None or when < since:
            continue
        sha = str(run.get("head_sha") or "")
        if sha:
            seen = by_sha.setdefault(sha, {"red": set(), "green": set()})
            seen[verdict].add(str(run.get("event") or "unknown"))
            if verdict == "red" and (
                sha not in last_red or _recency(run) > _recency(last_red[sha])
            ):
                last_red[sha] = run
        if verdict == "green" and int(run.get("run_attempt") or 1) > 1:
            reruns.append(
                {
                    "run_id": run.get("id"),
                    "attempts": run.get("run_attempt"),
                    "url": run.get("html_url"),
                }
            )
            involved.append((_recency(run), _failing_run(run, "passed_on_rerun")))
    flips = [
        {
            "sha": sha[:12],
            "failed_on": sorted(seen["red"]),
            "passed_on": sorted(seen["green"]),
        }
        for sha, seen in sorted(by_sha.items())
        if seen["red"] and seen["green"]
    ]
    involved += [
        (_recency(last_red[sha]), _failing_run(last_red[sha], "mixed_result"))
        for sha, seen in by_sha.items()
        if seen["red"] and seen["green"]
    ]
    involved.sort(key=lambda pair: pair[0], reverse=True)
    return {
        "failing_runs": [entry for _, entry in involved[:FLAKY_RUNS_CAP]],
        "passed_on_rerun": reruns[:10],
        "mixed_result_commits": flips[:10],
        "events": len(reruns) + len(flips),
    }


def _workflow_findings(
    ctx: Context,
    repo: Repo,
    workflow: dict[str, Any],
    runs: list[dict[str, Any]],
    history_complete: bool,
) -> list[Finding]:
    key = _workflow_key(workflow)
    name = str(workflow.get("name") or key)[:80]
    branch = repo.default_branch
    decisive = [run for run in runs if _verdict(run) is not None]
    decisive.sort(key=lambda run: (run.get("created_at") or "", run.get("id") or 0), reverse=True)
    if not decisive:
        return []

    flaky_days = int(ctx.threshold("ci_flaky_days", 14))
    flaky = _flaky_evidence(decisive, ctx.now - timedelta(days=flaky_days))
    latest = decisive[0]

    if _verdict(latest) == "red":
        streak = []
        last_green = None
        for run in decisive:
            if _verdict(run) == "green":
                last_green = run
                break
            streak.append(run)
        first_red = _run_time(streak[-1])
        red_days = max(0, (ctx.now - first_red).days) if first_red else None
        lower_bound = last_green is None and not history_complete
        if lower_bound:
            since_text = (
                f"It has been red since at least {_day(first_red)}: none of the "
                f"{len(streak)} most recent runs passed"
            )
        elif last_green is None:
            since_text = (
                f"It has never passed on {branch}; the first of {len(streak)} "
                f"failing runs was on {_day(first_red)}"
            )
        else:
            since_text = (
                f"It has been red since {_day(first_red)} "
                f"({len(streak)} failing in a row; last passed {_day(_run_time(last_green))})"
            )
        detail = (
            f"The latest completed run of {name} on {branch} ended in "
            f"{latest.get('conclusion')} on {_day(_run_time(latest))}. {since_text}."
        )
        if flaky["events"]:
            detail += f" It was also flaky in the last {flaky_days} days."
        return [
            Finding(
                collector=NAME,
                repo=repo.name,
                key=f"red:{key}",
                severity="high",
                title=f"Workflow {name} is failing on {branch}",
                detail=detail,
                evidence={
                    "workflow": key,
                    "workflow_id": workflow.get("id"),
                    "branch": branch,
                    # `latest` is the newest run with a verdict, and that
                    # verdict is red: this is the failing run itself.
                    "run_id": latest.get("id"),
                    "html_url": latest.get("html_url"),
                    "run_number": latest.get("run_number"),
                    "conclusion": latest.get("conclusion"),
                    "event": latest.get("event"),
                    "head_sha": latest.get("head_sha"),
                    "latest_run_at": latest.get("run_started_at") or latest.get("created_at"),
                    "red_since": first_red.isoformat() if first_red else None,
                    "red_since_is_lower_bound": lower_bound,
                    "red_days": red_days,
                    "failing_streak": len(streak),
                    "last_success_at": (
                        (last_green.get("run_started_at") or last_green.get("created_at"))
                        if last_green
                        else None
                    ),
                    "flaky": flaky if flaky["events"] else None,
                },
                url=latest.get("html_url") or workflow.get("html_url"),
            )
        ]

    if flaky["events"] >= max(1, int(ctx.threshold("ci_flaky_min_events", 1))):
        parts = []
        if flaky["passed_on_rerun"]:
            parts.append(f"{len(flaky['passed_on_rerun'])} run(s) passed only after a re-run")
        if flaky["mixed_result_commits"]:
            mixed = flaky["mixed_result_commits"]
            failed_on = sorted({e for m in mixed for e in m["failed_on"]})
            passed_on = sorted({e for m in mixed for e in m["passed_on"]})
            parts.append(
                f"{len(mixed)} commit(s) both failed (on {', '.join(failed_on)}) "
                f"and passed (on {', '.join(passed_on)})"
            )
        medium_at = int(ctx.threshold("ci_flaky_medium_events", 4))
        return [
            Finding(
                collector=NAME,
                repo=repo.name,
                key=f"flaky:{key}",
                severity="medium" if flaky["events"] >= medium_at else "low",
                title=f"Workflow {name} is flaky on {branch}",
                detail=(
                    f"In the last {flaky_days} days on {branch}: {' and '.join(parts)}. "
                    "The workflow is green now, but its result does not depend only on the code."
                ),
                evidence={
                    "workflow": key,
                    "workflow_id": workflow.get("id"),
                    "branch": branch,
                    "window_days": flaky_days,
                    **flaky,
                },
                url=workflow.get("html_url"),
            )
        ]
    return []


def _collect_repo(ctx: Context, repo: Repo) -> list[Finding]:
    try:
        workflows = _items(
            ctx.gh.repo_get(repo.name, "actions/workflows", {"per_page": 100}), "workflows"
        )
    except GHError as exc:
        if _unavailable(exc):
            return []
        raise
    if not workflows:
        return []

    findings: list[Finding] = []
    active: dict[Any, dict[str, Any]] = {}
    for workflow in workflows:
        state = workflow.get("state")
        if state == "active":
            active[workflow.get("id")] = workflow
        elif state == "disabled_inactivity":
            key = _workflow_key(workflow)
            name = str(workflow.get("name") or key)[:80]
            findings.append(
                Finding(
                    collector=NAME,
                    repo=repo.name,
                    key=f"disabled:{key}",
                    severity="low",
                    title=f"Scheduled workflow {name} was disabled by GitHub for inactivity",
                    detail=(
                        "GitHub turns off scheduled workflows after 60 days without repo "
                        "activity. Whatever this one checked on a timer is no longer being "
                        "checked. Re-enable it from the Actions tab, or delete it."
                    ),
                    evidence={
                        "workflow": key,
                        "workflow_id": workflow.get("id"),
                        "state": state,
                        "updated_at": workflow.get("updated_at"),
                    },
                    url=workflow.get("html_url"),
                )
            )
    if not active:
        return findings

    window = max(1, min(int(ctx.threshold("ci_runs_window", 100)), 100))
    params = {"branch": repo.default_branch, "per_page": window, "exclude_pull_requests": True}
    try:
        runs = _items(ctx.gh.repo_get(repo.name, "actions/runs", params), "workflow_runs")
    except GHError as exc:
        if _unavailable(exc):
            return findings
        raise

    window_full = len(runs) >= window
    grouped: dict[Any, list[dict[str, Any]]] = {}
    for run in runs:
        if run.get("event") in _PR_EVENTS:
            continue
        grouped.setdefault(run.get("workflow_id"), []).append(run)

    # A busy workflow can push a quiet one (a weekly schedule, a release job)
    # out of the window entirely. Look those up one by one, within a cap.
    complete: set[Any] = set()
    if window_full:
        missing = [wid for wid in active if wid not in grouped]
        for wid in missing[: max(0, int(ctx.threshold("ci_max_extra_workflows", 4)))]:
            try:
                extra = _items(
                    ctx.gh.repo_get(
                        repo.name,
                        f"actions/workflows/{int(wid)}/runs",
                        {
                            "branch": repo.default_branch,
                            "per_page": 30,
                            "exclude_pull_requests": True,
                        },
                    ),
                    "workflow_runs",
                )
            except GHError as exc:
                if _unavailable(exc):
                    continue
                raise
            grouped[wid] = [run for run in extra if run.get("event") not in _PR_EVENTS]
            if len(extra) < 30:
                complete.add(wid)

    for wid, workflow in active.items():
        history_complete = (not window_full) or wid in complete
        findings.extend(
            _workflow_findings(ctx, repo, workflow, grouped.get(wid, []), history_complete)
        )
    return findings


def collect(ctx: Context) -> list[Finding]:
    def one(repo: Repo) -> list[Finding]:
        try:
            return _collect_repo(ctx, repo)
        except GHError as exc:
            status = f" (HTTP {exc.status})" if exc.status else ""
            ctx.error(NAME, repo.name, f"could not read Actions data{status}: {exc}")
        except Exception as exc:  # noqa: BLE001 - one odd payload must not lose the fleet
            ctx.error(NAME, repo.name, f"unexpected {type(exc).__name__}: {exc}")
        return []

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=max(1, min(int(ctx.config.workers), 16))) as pool:
        for result in pool.map(one, ctx.repos):
            findings.extend(result)
    return findings
