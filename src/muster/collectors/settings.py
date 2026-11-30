"""Repository settings: the switches GitHub leaves off by default.

Per repo, at most five calls: the repo itself, classic branch protection, the
rules that apply to the default branch, open secret scanning alerts, and
(only when protection exists without required checks) a listing of
.github/workflows.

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
  branch-protection-unavailable   info      Private repo whose plan does not
                                            include branch protection, so
                                            nothing is claimed.
  security-settings-not-visible   info      Public repo where the token cannot
                                            see security_and_analysis.
  no-license                      info      Public repo with no detected
                                            license.

The Dependabot alerts switch is not looked at here: the deps collector owns
it (`alerts-disabled`).

What counts as an answer, and what counts as unread
    "Clean" and "not applicable" are only said on positive evidence:

    - 404 from branch protection or the rules API: there is none.
    - 403 from either on a private repo with GitHub's plan wording ("Upgrade
      to GitHub Pro or make this repository public to enable this feature."):
      the plan does not include it, hence `branch-protection-unavailable`.
    - 404 from the secret scanning alerts API ("Secret scanning is disabled
      on this repository."), or a 403 with that same wording: no alerts.

    Every other failure of those calls (any other 403, including rate limits
    and "Resource not accessible by personal access token", and 5xx or
    timeouts) goes through ctx.error with the check it leaves open, so the
    state layer keeps those findings as unread while the repo's other checks
    still report:

      check="secret-scanning-alerts"   the alerts list could not be read
      check="no-branch-protection",
      check="no-required-status-checks",
      check="branch-protection-unavailable"
                                       protection or rules could not be read
                                       and what was read does not settle it
                                       (one error per check left open)

    A failure reading the repository itself is an error for the whole repo.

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

# UNAVAILABLE: GitHub positively said the plan does not include the feature.
# UNREAD: the call failed and says nothing either way.
PRESENT, ABSENT, UNAVAILABLE, UNREAD = "present", "absent", "unavailable", "unread"

_BRANCH_CHECKS = (
    "no-branch-protection",
    "no-required-status-checks",
    "branch-protection-unavailable",
)


def _error(ctx: Context, repo: str, message: str, check: str) -> None:
    try:
        ctx.error(NAME, repo, message, check=check)
    except TypeError:  # a Context from before errors could name a check
        ctx.error(NAME, repo, message)


def _describe(exc: GHError) -> str:
    status = f"HTTP {exc.status}: " if exc.status and f"HTTP {exc.status}" not in str(exc) else ""
    return f"{status}{exc}"


def _plan_limited(exc: GHError) -> bool:
    """GitHub's 403 for a feature the plan lacks on a private repo."""
    message = str(exc).lower()
    return exc.status == 403 and "upgrade to github" in message and "enable this feature" in message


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


def _failed(exc: GHError, private: bool) -> tuple[str, Any]:
    if exc.status == 404:
        return ABSENT, None
    if private and _plan_limited(exc):
        return UNAVAILABLE, None
    return UNREAD, _describe(exc)


def _read_protection(ctx: Context, repo: str, branch: str, private: bool) -> tuple[str, Any]:
    """(state, payload). The payload of UNREAD is why."""
    try:
        return PRESENT, ctx.gh.repo_get(repo, f"branches/{quote(branch, safe='')}/protection")
    except GHError as exc:
        return _failed(exc, private)


def _read_rules(ctx: Context, repo: str, branch: str, private: bool) -> tuple[str, Any]:
    try:
        rules = ctx.gh.repo_paged(repo, f"rules/branches/{quote(branch, safe='')}")
    except GHError as exc:
        return _failed(exc, private)
    rules = [rule for rule in rules if isinstance(rule, dict)]
    return (PRESENT if rules else ABSENT), rules


def _requires_checks(protection: Any, rules: Any) -> bool:
    if isinstance(protection, dict):
        required = protection.get("required_status_checks")
        if isinstance(required, dict) and (required.get("contexts") or required.get("checks")):
            return True
    return isinstance(rules, list) and any(
        rule.get("type") == "required_status_checks" for rule in rules
    )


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
    protection_state, protection = _read_protection(ctx, name, branch, not public)
    rules_state, rules = _read_rules(ctx, name, branch, not public)
    states = {"protection": protection_state, "rules": rules_state}
    unread = "; ".join(
        f"{what}: {why}"
        for what, state, why in (
            ("branch protection", protection_state, protection),
            ("rules", rules_state, rules),
        )
        if state == UNREAD
    )

    def branch_unread(why: str, checks: tuple[str, ...]) -> None:
        for check in checks:
            _error(ctx, name, f"could not tell `{check}` for {branch}: {why}", check)

    if PRESENT in states.values():
        if _requires_checks(
            protection if protection_state == PRESENT else None,
            rules if rules_state == PRESENT else None,
        ):
            pass  # settled by what was read, whatever the other call did
        elif unread:
            # The half that was not read might be the one requiring checks.
            branch_unread(unread, ("no-required-status-checks",))
        else:
            try:
                has_workflows = _has_workflows(ctx, name)
            except GHError as exc:
                has_workflows = False
                branch_unread(
                    f".github/workflows could not be listed: {_describe(exc)}",
                    ("no-required-status-checks",),
                )
            if has_workflows:
                add(
                    "no-required-status-checks",
                    "low",
                    "Default branch is protected but no status check is required",
                    "The repo has workflows, yet nothing has to pass before a change "
                    f"lands on the default branch ({branch}).",
                    {"branch": branch, **states},
                    f"{base}/settings/branches",
                )
    elif unread:
        branch_unread(unread, _BRANCH_CHECKS)
    elif UNAVAILABLE in states.values():
        add(
            "branch-protection-unavailable",
            "info",
            "Branch protection is not available on this private repo",
            "GitHub answered that the plan does not include branch protection for "
            "private repos. Nothing is claimed about whether the default branch is "
            "protected.",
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

    # -- open secret scanning alerts -----------------------------------------
    try:
        alerts = ctx.gh.repo_paged(
            name,
            "secret-scanning/alerts",
            {"state": "open", "hide_secret": True},
            limit=ALERT_PAGE_LIMIT,
        )
    except GHError as exc:
        alerts = []
        disabled = exc.status == 404 or (
            exc.status == 403 and "secret scanning is disabled" in str(exc).lower()
        )
        if not disabled:
            _error(
                ctx,
                name,
                f"secret scanning alerts could not be read: {_describe(exc)}",
                "secret-scanning-alerts",
            )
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
