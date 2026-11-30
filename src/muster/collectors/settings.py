"""Repository settings: the switches GitHub leaves off by default.

Per repo, at most six calls: the repo itself, classic branch protection, the
rules that apply to the default branch, vulnerability alerts, open secret
scanning alerts, and (only when protection exists without required checks) a
listing of .github/workflows.

Findings (key, severity):

  secret-scanning-alerts          critical  Open secret scanning alerts. Only
                                            the count is recorded; the request
                                            asks GitHub to hide the secret and
                                            nothing from an alert is kept.
  no-branch-protection            medium    Default branch has neither classic
                                            protection nor any ruleset rule.
                                            Medium when the repo was pushed in
                                            the last `settings_active_days`,
                                            otherwise low. Same key either way.
  secret-scanning                 medium    Public repo with secret scanning or
                                            push protection disabled. One
                                            finding naming which.
  no-required-status-checks       low       Default branch is protected, the
                                            repo has workflows, and nothing
                                            requires a check to pass.
  vulnerability-alerts-off        low       Dependabot vulnerability alerts are
                                            disabled.
  branch-protection-unavailable   info      Private repo where the plan (or the
                                            token) does not expose branch
                                            protection, so nothing is claimed.
  security-settings-not-visible   info      Public repo where the token cannot
                                            see security_and_analysis.
  no-license                      info      Public repo with no detected
                                            license.

A 403 reading branch protection on a public repo means the token cannot read
it; that is reported through ctx.error (unread), not as a finding. A 403 or
404 from the secret scanning alerts API means not enabled or not visible and
is silent, as is a 403 from the vulnerability alerts API.

Titles are the same for every repo with the same finding (the report
collapses identical findings across repos by title), so they never carry the
branch name; that is in detail and evidence. The one title that varies,
`secret-scanning`, varies by which switch is off.

Thresholds (ctx.threshold):

  settings_active_days  30
      A repo pushed within this many days counts as active, which raises a
      missing-branch-protection finding from low to medium.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from muster.collectors import Context
from muster.gh import GHError
from muster.models import Finding, Repo

NAME = "settings"

DEFAULT_ACTIVE_DAYS = 30
ALERT_PAGE_LIMIT = 100

PRESENT, ABSENT, UNAVAILABLE = "present", "absent", "unavailable"


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _status(data: dict[str, Any], name: str) -> str | None:
    entry = data.get(name)
    return entry.get("status") if isinstance(entry, dict) else None


def _read_protection(ctx: Context, repo: str, branch: str) -> tuple[str, Any]:
    try:
        return PRESENT, ctx.gh.repo_get(repo, f"branches/{quote(branch, safe='')}/protection")
    except GHError as exc:
        if exc.status == 404:
            return ABSENT, None
        if exc.status == 403:
            return UNAVAILABLE, None
        raise


def _read_rules(ctx: Context, repo: str, branch: str) -> tuple[str, list[Any]]:
    try:
        rules = ctx.gh.repo_paged(repo, f"rules/branches/{quote(branch, safe='')}")
    except GHError as exc:
        if exc.status == 404:
            return ABSENT, []
        if exc.status == 403:
            return UNAVAILABLE, []
        raise
    rules = [rule for rule in rules if isinstance(rule, dict)]
    return (PRESENT if rules else ABSENT), rules


def _requires_checks(protection: Any, rules: list[Any]) -> bool:
    if isinstance(protection, dict):
        required = protection.get("required_status_checks")
        if isinstance(required, dict) and (required.get("contexts") or required.get("checks")):
            return True
    return any(rule.get("type") == "required_status_checks" for rule in rules)


def _has_workflows(ctx: Context, repo: str) -> bool:
    return any(
        entry.lower().endswith((".yml", ".yaml")) for entry in ctx.gh.ls(repo, ".github/workflows")
    )


def _collect_repo(ctx: Context, repo: Repo) -> list[Finding]:
    name = repo.name
    base = ctx.repo_url(name)
    data = ctx.gh.repo_get(name)
    if not isinstance(data, dict):
        raise GHError("unexpected response for the repository")

    visibility = data.get("visibility") or ("private" if data.get("private") else "public")
    public = visibility == "public"
    branch = data.get("default_branch") or repo.default_branch
    findings: list[Finding] = []

    def add(key: str, severity: str, title: str, detail: str, evidence: dict, url: str) -> None:
        findings.append(Finding(NAME, name, key, severity, title, detail, evidence, url))

    # -- branch protection ---------------------------------------------------
    protection_state, protection = _read_protection(ctx, name, branch)
    rules_state, rules = _read_rules(ctx, name, branch)
    states = {"protection": protection_state, "rules": rules_state}

    if PRESENT in states.values():
        if not _requires_checks(protection, rules) and _has_workflows(ctx, name):
            add(
                "no-required-status-checks",
                "low",
                "Default branch is protected but no status check is required",
                "The repo has workflows, yet nothing has to pass before a change "
                f"lands on the default branch ({branch}).",
                {"branch": branch, **states},
                f"{base}/settings/branches",
            )
    elif UNAVAILABLE in states.values():
        if public:
            ctx.error(NAME, name, f"branch protection on {branch} is not readable with this token")
        else:
            add(
                "branch-protection-unavailable",
                "info",
                "Branch protection is not available on this private repo",
                "GitHub refused to show branch protection, which on a private repo "
                "usually means the plan does not include it. Nothing is claimed "
                "about whether the default branch is protected.",
                {"branch": branch, "visibility": visibility, **states},
                f"{base}/settings/branches",
            )
    else:
        days = int(ctx.threshold("settings_active_days", DEFAULT_ACTIVE_DAYS))
        pushed = _parse_time(data.get("pushed_at") or repo.pushed_at)
        active = pushed is not None and ctx.now - pushed <= timedelta(days=days)
        add(
            "no-branch-protection",
            "medium" if active else "low",
            "Default branch has no branch protection and no ruleset",
            "Anyone with write access, including a leaked token, can push or "
            f"force-push straight to the default branch ({branch}). "
            + (
                f"The repo was pushed within the last {days} days."
                if active
                else f"The repo has not been pushed in the last {days} days."
            ),
            {
                "branch": branch,
                "pushed_at": data.get("pushed_at") or repo.pushed_at,
                "active": active,
                "active_days": days,
            },
            f"{base}/settings/branches",
        )

    # -- secret scanning switches (public repos) -----------------------------
    if public:
        security = data.get("security_and_analysis")
        if isinstance(security, dict):
            switches = {
                "secret scanning": _status(security, "secret_scanning"),
                "push protection": _status(security, "secret_scanning_push_protection"),
            }
            off = [label for label, status in switches.items() if status != "enabled"]
            if off:
                add(
                    "secret-scanning",
                    "medium",
                    "Public repo with " + " and ".join(off) + " off",
                    "Both are free on public repos. Without them a pushed credential "
                    "is neither blocked nor reported.",
                    {
                        "secret_scanning": switches["secret scanning"],
                        "push_protection": switches["push protection"],
                    },
                    f"{base}/settings/security_analysis",
                )
        else:
            add(
                "security-settings-not-visible",
                "info",
                "Security settings are not visible to this token",
                "The repository response carried no security_and_analysis block, so "
                "secret scanning and push protection could not be checked.",
                {"visibility": visibility},
                f"{base}/settings/security_analysis",
            )

    # -- vulnerability alerts ------------------------------------------------
    try:
        ctx.gh.repo_get(name, "vulnerability-alerts")
    except GHError as exc:
        if exc.status == 404:
            add(
                "vulnerability-alerts-off",
                "low",
                "Dependabot vulnerability alerts are off",
                "GitHub will not report known-vulnerable dependencies for this repo.",
                {"visibility": visibility},
                f"{base}/settings/security_analysis",
            )
        elif exc.status != 403:
            raise

    # -- open secret scanning alerts -----------------------------------------
    try:
        alerts = ctx.gh.repo_paged(
            name,
            "secret-scanning/alerts",
            {"state": "open", "hide_secret": True},
            limit=ALERT_PAGE_LIMIT,
        )
    except GHError as exc:
        if exc.status not in (403, 404):
            raise
        alerts = []
    if alerts:
        count = len(alerts)
        capped = count >= ALERT_PAGE_LIMIT
        add(
            "secret-scanning-alerts",
            "critical",
            "Open secret scanning alerts",
            f"GitHub has detected {'at least ' if capped else ''}{count} secret"
            f"{'' if count == 1 else 's'} in this repo that "
            f"{'is' if count == 1 else 'are'} still open. Revoke first, then resolve "
            "the alert.",
            {"open_alerts": count, "count_is_lower_bound": capped},
            f"{base}/security/secret-scanning",
        )

    # -- license -------------------------------------------------------------
    if public and not data.get("license"):
        add(
            "no-license",
            "info",
            "Public repo with no license",
            "Without a license nobody else may legally reuse the code.",
            {"visibility": visibility},
            base,
        )

    return findings


def collect(ctx: Context) -> list[Finding]:
    def one(repo: Repo) -> list[Finding]:
        try:
            return _collect_repo(ctx, repo)
        except Exception as exc:  # noqa: BLE001 - one repo must not lose the rest
            ctx.error(NAME, repo.name, f"{type(exc).__name__}: {exc}")
            return []

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=max(1, min(ctx.config.workers, 8))) as pool:
        for result in pool.map(one, ctx.repos):
            findings.extend(result)
    return findings
