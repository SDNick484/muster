"""Run the collectors and assemble Facts."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import httpx

from muster import collectors
from muster.config import Config
from muster.gh import GH, GHError
from muster.models import Facts, Finding, Repo, severity_rank


def discover_repos(gh: GH, config: Config, now: datetime) -> list[Repo]:
    """List the owner's repos and apply the selection rules from config."""
    raw = gh.get_paged(f"users/{gh.owner}/repos", {"type": "owner", "sort": "pushed"}, limit=1000)
    if not any(r.get("private") for r in raw):
        # users/{owner}/repos never returns private repos. If the token
        # belongs to the owner, user/repos does.
        try:
            mine = gh.get_paged("user/repos", {"affiliation": "owner", "sort": "pushed"}, limit=1000)
        except GHError:
            mine = []  # a token that cannot list its own repos sees public ones only
        if mine and all(r["owner"]["login"].lower() == gh.owner.lower() for r in mine):
            raw = mine

    cutoff = None
    if config.pushed_within_days > 0:
        cutoff = now - timedelta(days=config.pushed_within_days)

    repos: list[Repo] = []
    for item in raw:
        name = item["name"]
        if config.include and name not in config.include:
            continue
        if name in config.exclude:
            continue
        if item.get("fork") and not config.include_forks:
            continue
        if item.get("archived") and not config.include_archived:
            continue
        pushed = item.get("pushed_at")
        if cutoff and pushed and datetime.fromisoformat(pushed) < cutoff:
            continue
        repos.append(
            Repo(
                name=name,
                private=bool(item.get("private")),
                fork=bool(item.get("fork")),
                archived=bool(item.get("archived")),
                default_branch=item.get("default_branch") or "main",
                language=item.get("language"),
                pushed_at=pushed,
            )
        )
    return sorted(repos, key=lambda r: r.name)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-severity_rank(f.severity), f.repo, f.collector, f.key))


def run_collectors(
    gh: GH,
    config: Config,
    now: datetime | None = None,
    http: httpx.Client | None = None,
    repos: list[Repo] | None = None,
) -> Facts:
    now = now or datetime.now(UTC)
    repos = repos if repos is not None else discover_repos(gh, config, now)
    own_http = http is None
    http = http or httpx.Client(timeout=30.0, headers={"User-Agent": "muster"})
    ctx = collectors.Context(gh=gh, config=config, repos=repos, now=now, http=http)

    def one(name: str) -> list[Finding]:
        try:
            return collectors.load(name)(ctx)
        except Exception as exc:  # noqa: BLE001 - report, never lose the run
            ctx.error(name, None, f"collector crashed: {type(exc).__name__}: {exc}")
            return []

    findings: list[Finding] = []
    try:
        # Each collector fans out across repos with its own pool of
        # config.workers, so only a few collectors run side by side.
        with ThreadPoolExecutor(max_workers=3) as pool:
            for result in pool.map(one, config.collectors):
                findings.extend(result)
    finally:
        if own_http:
            http.close()

    # A duplicate id would corrupt the nightly diff; keep the worst one.
    by_id: dict[str, Finding] = {}
    for finding in findings:
        kept = by_id.get(finding.id)
        if kept is None or severity_rank(finding.severity) > severity_rank(kept.severity):
            by_id[finding.id] = finding

    # deps and settings both notice the Dependabot alerts switch being off.
    # Keep the deps finding (it says what is lost) and drop the echo.
    for finding in list(by_id.values()):
        if finding.collector == "deps" and finding.key == "alerts-disabled":
            by_id.pop(f"settings:{finding.repo}:vulnerability-alerts-off", None)

    return Facts(
        generated_at=now.isoformat(timespec="seconds"),
        owner=gh.owner,
        repos=repos,
        findings=sort_findings(list(by_id.values())),
        errors=list(ctx.errors),
        collectors_run=list(config.collectors),
    )
