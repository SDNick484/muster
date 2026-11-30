"""backlog collector: work that is open and waiting on a human.

Per repo it reads the open pull requests and the open issues (two API calls),
then looks at check runs, and reviews when the checks are green, for a capped
number of pull requests. It emits:

  ready:pr-<number>   low     A non-draft PR whose checks are all green, with
                              no requested reviewer and no outstanding
                              "changes requested" review. It is only waiting
                              for someone to press merge. Medium once it has
                              been green for more than
                              `backlog_ready_medium_days`.
  stale:pr-<number>   low     A PR (draft or not) opened more than
                              `backlog_stale_pr_days` ago that is not ready
                              to merge.
  dependabot-prs      low     One rollup per repo for all open Dependabot
                              PRs, once the oldest has been open for
                              `backlog_dependabot_grace_days` (a PR opened
                              last night is not a backlog yet). Medium when
                              there are at least
                              `backlog_dependabot_medium_count` of them or the
                              oldest is older than
                              `backlog_dependabot_medium_days`.
  prompt-issues       info    How many open issues have a title starting with
                              "Prompt:" (planned work queued for an agent).

The PR number is the identity of a PR, so it belongs in the key. Ages,
counts, SHAs, and check results live in evidence and detail.

Rules:
  - A PR gets at most one finding: ready wins over stale.
  - Dependabot PRs never get their own finding and cost no extra API calls.
  - Only non-draft PRs with no requested reviewers have their checks read,
    oldest first, at most `backlog_max_prs_checked` per repo. A PR with no
    check runs at all is never called ready.
  - "Green since" is when the last check run on the head commit completed.
  - The issues API also returns pull requests; those are filtered out.
  - 403, 404, and 410 (issues turned off) mean "not available": no finding
    and no error for that part. Rate limiting and everything else is reported
    through ctx.error for that repo, and the other repos carry on.

Thresholds (ctx.threshold):
  backlog_stale_pr_days            30  Age at which an open PR is stale.
  backlog_ready_medium_days        7   Days green before ready becomes medium.
  backlog_max_prs_checked          5   PRs per repo whose checks are read.
  backlog_dependabot_grace_days    2   Age of the oldest Dependabot PR below
                                       which no rollup is emitted.
  backlog_dependabot_medium_count  5   Open Dependabot PRs that make the
                                       rollup medium.
  backlog_dependabot_medium_days   30  Age of the oldest Dependabot PR that
                                       makes the rollup medium.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

from muster.collectors import Context
from muster.gh import GHError
from muster.models import Finding, Repo

NAME = "backlog"

_DEPENDABOT = frozenset({"dependabot[bot]", "dependabot-preview[bot]"})
_SHA = re.compile(r"^[0-9a-f]{40,64}$")
_GREEN = frozenset({"success", "neutral", "skipped"})
_PAGE = 100


def _parse(stamp: Any) -> datetime | None:
    if not isinstance(stamp, str) or not stamp:
        return None
    try:
        parsed = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _days(now: datetime, then: datetime | None) -> int | None:
    return max(0, (now - then).days) if then else None


def _unavailable(exc: GHError) -> bool:
    if exc.status in (404, 410):
        return True
    if exc.status == 403:
        return "rate limit" not in str(exc).lower()
    return False


def _items(data: Any, field: str | None = None) -> list[dict[str, Any]]:
    if field and isinstance(data, dict):
        data = data.get(field)
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def _login(item: dict[str, Any]) -> str:
    return str((item.get("user") or {}).get("login") or "")


def _short(text: Any, limit: int = 100) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _checks(ctx: Context, repo: Repo, sha: str) -> dict[str, Any]:
    """Summarize the check runs on one commit.

    state: green, failing, pending, none, or unknown (could not be read).
    """
    try:
        runs = _items(
            ctx.gh.repo_get(repo.name, f"commits/{sha}/check-runs", {"per_page": _PAGE}),
            "check_runs",
        )
    except GHError as exc:
        if _unavailable(exc):
            return {"state": "unknown", "total": 0}
        raise
    if not runs:
        return {"state": "none", "total": 0}
    pending = [r for r in runs if r.get("status") != "completed"]
    failing = [
        r for r in runs if r.get("status") == "completed" and r.get("conclusion") not in _GREEN
    ]
    passed = [r for r in runs if r.get("conclusion") == "success"]
    if failing:
        state = "failing"
    elif pending:
        state = "pending"
    elif passed:
        state = "green"
    else:
        state = "none"
    finished = [t for t in (_parse(r.get("completed_at")) for r in runs) if t]
    return {
        "state": state,
        "total": len(runs),
        "failing": sorted({str(r.get("name")) for r in failing})[:10],
        "green_since": max(finished).isoformat() if finished and state == "green" else None,
    }


def _changes_requested(ctx: Context, repo: Repo, number: int) -> bool:
    """True when some reviewer's latest verdict is "changes requested"."""
    try:
        reviews = _items(ctx.gh.repo_get(repo.name, f"pulls/{number}/reviews", {"per_page": _PAGE}))
    except GHError as exc:
        if _unavailable(exc):
            return False
        raise
    latest: dict[str, str] = {}
    for review in sorted(reviews, key=lambda r: str(r.get("submitted_at") or "")):
        state = review.get("state")
        if state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest[_login(review)] = state
    return "CHANGES_REQUESTED" in latest.values()


def _pr_findings(ctx: Context, repo: Repo, pulls: list[dict[str, Any]]) -> list[Finding]:
    now = ctx.now
    stale_days = int(ctx.threshold("backlog_stale_pr_days", 30))
    ready_medium = int(ctx.threshold("backlog_ready_medium_days", 7))
    max_checked = max(0, int(ctx.threshold("backlog_max_prs_checked", 5)))
    findings: list[Finding] = []

    bots = [p for p in pulls if _login(p) in _DEPENDABOT]
    humans = sorted(
        (p for p in pulls if _login(p) not in _DEPENDABOT and isinstance(p.get("number"), int)),
        key=lambda p: p["number"],
    )

    grace = int(ctx.threshold("backlog_dependabot_grace_days", 2))
    bot_ages = [_days(now, _parse(p.get("created_at"))) for p in bots]
    if bots and max((d for d in bot_ages if d is not None), default=grace) >= grace:
        opened = [t for t in (_parse(p.get("created_at")) for p in bots) if t]
        oldest = min(opened) if opened else None
        oldest_days = _days(now, oldest)
        many = int(ctx.threshold("backlog_dependabot_medium_count", 5))
        old = int(ctx.threshold("backlog_dependabot_medium_days", 30))
        medium = len(bots) >= many or (oldest_days is not None and oldest_days > old)
        noun = "PR" if len(bots) == 1 else "PRs"
        detail = f"{len(bots)} Dependabot {noun} open"
        if oldest_days is not None:
            detail += f", the oldest for {oldest_days} days"
        detail += f". Merge or close {'it' if len(bots) == 1 else 'them'} so updates do not pile up."
        findings.append(
            Finding(
                collector=NAME,
                repo=repo.name,
                key="dependabot-prs",
                severity="medium" if medium else "low",
                title="Dependabot PRs are waiting",
                detail=detail,
                evidence={
                    "count": len(bots),
                    "oldest_created_at": oldest.isoformat() if oldest else None,
                    "oldest_days": oldest_days,
                    "pulls": [
                        {"number": p.get("number"), "title": _short(p.get("title"))}
                        for p in bots[:20]
                    ],
                },
                url=f"{ctx.repo_url(repo.name)}/pulls?q=is%3Apr+is%3Aopen+author%3Aapp%2Fdependabot",
            )
        )

    checked = 0
    for pr in humans:
        number = pr["number"]
        title = _short(pr.get("title"))
        created = _parse(pr.get("created_at"))
        age = _days(now, created)
        draft = bool(pr.get("draft"))
        waiting_on_review = bool(pr.get("requested_reviewers") or pr.get("requested_teams"))
        sha = str((pr.get("head") or {}).get("sha") or "")
        evidence: dict[str, Any] = {
            "number": number,
            "title": title,
            "author": _login(pr),
            "draft": draft,
            "created_at": pr.get("created_at"),
            "updated_at": pr.get("updated_at"),
            "age_days": age,
            "head_sha": sha or None,
            "review_requested": waiting_on_review,
        }

        ready = False
        if not draft and not waiting_on_review and _SHA.match(sha) and checked < max_checked:
            checked += 1
            checks = _checks(ctx, repo, sha)
            evidence["checks"] = checks
            if checks["state"] == "green":
                ready = not _changes_requested(ctx, repo, number)
                evidence["changes_requested"] = not ready

        if ready:
            green_since = _parse(evidence["checks"].get("green_since")) or created
            if created and green_since and green_since < created:
                green_since = created
            waiting = _days(now, green_since) or 0
            evidence["waiting_days"] = waiting
            findings.append(
                Finding(
                    collector=NAME,
                    repo=repo.name,
                    key=f"ready:pr-{number}",
                    severity="medium" if waiting > ready_medium else "low",
                    title=f"PR #{number} is green and only waiting for a merge",
                    detail=(
                        f'"{title}" has passing checks, no requested reviewer, and no '
                        f"changes requested. It has been mergeable for {waiting} days."
                    ),
                    evidence=evidence,
                    url=pr.get("html_url"),
                )
            )
        elif age is not None and age > stale_days:
            state = (evidence.get("checks") or {}).get("state")
            why = "It is a draft. " if draft else ""
            if state == "failing":
                why += "Its checks are failing. "
            elif state == "pending":
                why += "Its checks have not finished. "
            elif waiting_on_review:
                why += "It is waiting on a requested review. "
            elif evidence.get("changes_requested"):
                why += "A reviewer requested changes. "
            findings.append(
                Finding(
                    collector=NAME,
                    repo=repo.name,
                    key=f"stale:pr-{number}",
                    severity="low",
                    title=f"PR #{number} has been open for more than {stale_days} days",
                    detail=f'"{title}" was opened {age} days ago. {why}Finish it or close it.',
                    evidence=evidence,
                    url=pr.get("html_url"),
                )
            )
    return findings


def _prompt_finding(ctx: Context, repo: Repo, issues: list[dict[str, Any]]) -> list[Finding]:
    prompts = [
        issue
        for issue in issues
        if "pull_request" not in issue
        and str(issue.get("title") or "").lstrip().lower().startswith("prompt:")
    ]
    if not prompts:
        return []
    opened = [t for t in (_parse(i.get("created_at")) for i in prompts) if t]
    oldest_days = _days(ctx.now, min(opened)) if opened else None
    noun = "issue" if len(prompts) == 1 else "issues"
    detail = f"{len(prompts)} open Prompt: {noun}"
    if oldest_days is not None:
        detail += f", the oldest opened {oldest_days} days ago"
    if len(issues) >= _PAGE:
        detail += f" (only the {_PAGE} most recent open issues and PRs were read)"
    return [
        Finding(
            collector=NAME,
            repo=repo.name,
            key="prompt-issues",
            severity="info",
            title="Prompt: issues are queued",
            detail=detail + ".",
            evidence={
                "count": len(prompts),
                "oldest_days": oldest_days,
                "issues": [
                    {"number": i.get("number"), "title": _short(i.get("title"))}
                    for i in prompts[:20]
                ],
            },
            url=f"{ctx.repo_url(repo.name)}/issues?q=is%3Aissue+is%3Aopen+in%3Atitle+Prompt",
        )
    ]


def _collect_repo(ctx: Context, repo: Repo) -> list[Finding]:
    findings: list[Finding] = []
    try:
        pulls = _items(
            ctx.gh.repo_get(
                repo.name,
                "pulls",
                {"state": "open", "sort": "created", "direction": "asc", "per_page": _PAGE},
            )
        )
    except GHError as exc:
        if not _unavailable(exc):
            raise
        pulls = []
    findings.extend(_pr_findings(ctx, repo, pulls))

    try:
        issues = _items(
            ctx.gh.repo_get(
                repo.name,
                "issues",
                {"state": "open", "sort": "created", "direction": "desc", "per_page": _PAGE},
            )
        )
    except GHError as exc:
        if not _unavailable(exc):
            raise
        issues = []
    findings.extend(_prompt_finding(ctx, repo, issues))
    return findings


def collect(ctx: Context) -> list[Finding]:
    def one(repo: Repo) -> list[Finding]:
        try:
            return _collect_repo(ctx, repo)
        except GHError as exc:
            status = f" (HTTP {exc.status})" if exc.status else ""
            ctx.error(NAME, repo.name, f"could not read pull requests or issues{status}: {exc}")
        except Exception as exc:  # noqa: BLE001 - one odd payload must not lose the fleet
            ctx.error(NAME, repo.name, f"unexpected {type(exc).__name__}: {exc}")
        return []

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=max(1, min(int(ctx.config.workers), 16))) as pool:
        for result in pool.map(one, ctx.repos):
            findings.extend(result)
    return findings
