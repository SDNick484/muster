"""deps: is Dependabot watching what the repo uses, and what has it found.

Two independent checks per repo, each with one stable finding key.

`dependabot-config` (low)
    The ecosystems the repo actually uses are detected from file names at
    the root and one level down in a short fixed list of directories:

        pyproject.toml, requirements*.txt, uv.lock   -> pip
        package.json                                 -> npm
        Cargo.toml                                   -> cargo
        go.mod                                       -> gomod
        Dockerfile, Dockerfile.*, *.Dockerfile       -> docker
        .github/workflows/*.yml or *.yaml            -> github-actions

    They are compared with `package-ecosystem` entries in
    .github/dependabot.yml (or .yaml). One finding per repo lists every
    missing ecosystem, or says there is no config at all, or that the config
    cannot be parsed. Python counts as covered by `pip`, and also by `uv`
    when a uv.lock exists. JavaScript counts as covered by `npm`, `pnpm`,
    `yarn`, or `bun`. A repo that uses none of the ecosystems gets no finding.

`alerts` (severity of the worst open alert)
    Open Dependabot alerts rolled up per repo: counts by severity, and the
    top few packages in evidence.

`alerts-disabled` (medium)
    GitHub answered 403 "Dependabot alerts are disabled for this
    repository." (the wording the API really uses). This collector is the
    only one that reports that switch.

When the alerts endpoint answers 403 or 404 for any other reason (the token
cannot see alerts, the repo is archived, a rate limit), that is reported
through ctx.error as "could not read", never as a finding and never as "no
alerts".

Errors name the check they cover, so a failure of one check does not keep
the other check's finding from resolving: check="alerts" (which covers the
keys `alerts` and `alerts-disabled`) when the alerts call failed, and
check="dependabot-config" when a listing or the config file could not be
read.

Thresholds (ctx.threshold):
    deps_top_packages   5    packages listed in the alerts finding's evidence
    deps_alert_limit    300  most open alerts read per repo
    deps_max_subdirs    3    one-level-down directories listed per repo

API calls per repo: root listing, .github listing, workflows listing, up to
`deps_max_subdirs` directory listings, one config file (two when only the
.yaml spelling exists), and the alerts list. Nine at most, usually five.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

import yaml

from muster.gh import GHError
from muster.models import Finding, Repo, severity_rank

if TYPE_CHECKING:
    from muster.collectors import Context

NAME = "deps"
MAX_CONFIG_BYTES = 512_000  # a real dependabot.yml is about 1 kB

# One level down, in this order, when the root listing shows them.
SUBDIRS = ("backend", "frontend", "server", "client", "web", "api", "app", "ui", "docker")

ECOSYSTEM_ORDER = ("pip", "npm", "cargo", "gomod", "docker", "github-actions")

# Dependabot `package-ecosystem` values that cover each detected ecosystem.
_SATISFIED_BY: dict[str, frozenset[str]] = {
    "pip": frozenset({"pip", "pipenv", "poetry", "pip-compile"}),
    "npm": frozenset({"npm", "pnpm", "yarn", "bun"}),
    "cargo": frozenset({"cargo"}),
    "gomod": frozenset({"gomod"}),
    "docker": frozenset({"docker"}),
    "github-actions": frozenset({"github-actions"}),
}

_ALERT_SEVERITY = {
    "low": "low",
    "medium": "medium",
    "moderate": "medium",
    "high": "high",
    "critical": "critical",
}


def detect_ecosystems(names: list[str]) -> dict[str, list[str]]:
    """Ecosystems implied by the file names in one directory listing.

    Returns ecosystem -> the file names that implied it. Directories (names
    with a trailing slash) are ignored.
    """
    found: dict[str, list[str]] = {}
    for name in names:
        if name.endswith("/"):
            continue
        lower = name.lower()
        eco: str | None = None
        if name in ("pyproject.toml", "uv.lock") or (
            lower.startswith("requirements") and lower.endswith(".txt")
        ):
            eco = "pip"
        elif name == "package.json":
            eco = "npm"
        elif name == "Cargo.toml":
            eco = "cargo"
        elif name == "go.mod":
            eco = "gomod"
        elif (
            lower == "dockerfile"
            or lower.startswith("dockerfile.")
            or lower.endswith(".dockerfile")
        ):
            eco = "docker"
        if eco:
            found.setdefault(eco, []).append(name)
    return found


def configured_ecosystems(text: str) -> set[str]:
    """`package-ecosystem` values in a dependabot.yml. Raises ValueError when
    the file is not YAML or not shaped like a Dependabot config."""
    try:
        data = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError) as exc:
        raise ValueError(f"not valid YAML: {(str(exc).splitlines() or [type(exc).__name__])[0]}") from exc
    if not isinstance(data, dict):
        raise ValueError("top level is not a mapping")  # noqa: TRY004
    updates = data.get("updates")
    if updates is None:
        return set()
    if not isinstance(updates, list):
        raise ValueError("`updates` is not a list")  # noqa: TRY004
    ecosystems: set[str] = set()
    for entry in updates:
        if isinstance(entry, dict) and isinstance(entry.get("package-ecosystem"), str):
            ecosystems.add(entry["package-ecosystem"].strip().lower())
    return ecosystems


def missing_ecosystems(used: set[str], configured: set[str], has_uv_lock: bool) -> list[str]:
    missing = []
    for eco in ECOSYSTEM_ORDER:
        if eco not in used:
            continue
        accepted = set(_SATISFIED_BY[eco])
        if eco == "pip" and has_uv_lock:
            accepted.add("uv")
        if not accepted & configured:
            missing.append(eco)
    return missing


def _used_ecosystems(ctx: Context, repo: Repo) -> tuple[dict[str, list[str]], list[str]]:
    """(ecosystem -> evidence paths, names under .github/)."""
    gh = ctx.gh
    ref = repo.default_branch
    root = gh.ls(repo.name, "", ref)
    used: dict[str, list[str]] = {}
    for eco, names in detect_ecosystems(root).items():
        used.setdefault(eco, []).extend(names)

    max_subdirs = int(ctx.threshold("deps_max_subdirs", 3))
    subdirs = [d for d in SUBDIRS if f"{d}/" in root][:max_subdirs]
    for sub in subdirs:
        for eco, names in detect_ecosystems(gh.ls(repo.name, sub, ref)).items():
            used.setdefault(eco, []).extend(f"{sub}/{n}" for n in names)

    dot_github: list[str] = []
    if ".github/" in root:
        dot_github = gh.ls(repo.name, ".github", ref)
        if "workflows/" in dot_github:
            workflows = [
                n
                for n in gh.ls(repo.name, ".github/workflows", ref)
                if n.endswith((".yml", ".yaml"))
            ]
            if workflows:
                used["github-actions"] = [f".github/workflows/{n}" for n in workflows]
    return used, dot_github


def _config_finding(ctx: Context, repo: Repo) -> Finding | None:
    used, dot_github = _used_ecosystems(ctx, repo)
    if not used:
        return None
    used_list = [e for e in ECOSYSTEM_ORDER if e in used]
    url = ctx.repo_url(repo.name)
    evidence: dict[str, Any] = {
        "used": used_list,
        "detected_from": {e: sorted(used[e])[:5] for e in used_list},
    }

    config_path = next(
        (f".github/{n}" for n in ("dependabot.yml", "dependabot.yaml") if n in dot_github), None
    )
    text = ctx.gh.file(repo.name, config_path, repo.default_branch) if config_path else None
    if text is not None and len(text) > MAX_CONFIG_BYTES:
        # Reported by _collect_repo as an error scoped to this check.
        raise GHError(f"{config_path} is over {MAX_CONFIG_BYTES} bytes and was not parsed")
    if text is None:
        return Finding(
            collector=NAME,
            repo=repo.name,
            key="dependabot-config",
            severity="low",
            title="No Dependabot config",
            detail=(
                f"The repo uses {_join(used_list)} but has no .github/dependabot.yml, "
                "so nothing proposes dependency updates."
            ),
            evidence={**evidence, "config": None, "configured": [], "missing": used_list},
            url=url,
        )

    config_url = f"{url}/blob/{repo.default_branch}/{config_path}"
    try:
        configured = configured_ecosystems(text)
    except ValueError as exc:
        return Finding(
            collector=NAME,
            repo=repo.name,
            key="dependabot-config",
            severity="low",
            title="Dependabot config cannot be parsed",
            detail=f"{config_path} is {exc}. Dependabot ignores a config it cannot read.",
            evidence={**evidence, "config": config_path, "problem": str(exc)[:200]},
            url=config_url,
        )

    has_uv_lock = any(p.rsplit("/", 1)[-1] == "uv.lock" for p in used.get("pip", []))
    missing = missing_ecosystems(set(used), configured, has_uv_lock)
    if not missing:
        return None
    return Finding(
        collector=NAME,
        repo=repo.name,
        key="dependabot-config",
        severity="low",
        title=f"Dependabot config does not cover {_join(missing)}",
        detail=(
            f"{config_path} has updates for {_join(sorted(configured)) or 'nothing'}, "
            f"but the repo also uses {_join(missing)}."
        ),
        evidence={
            **evidence,
            "config": config_path,
            "configured": sorted(configured),
            "missing": missing,
        },
        url=config_url,
    )


def _join(items: list[str]) -> str:
    if len(items) <= 2:
        return " and ".join(items)
    return ", ".join(items[:-1]) + ", and " + items[-1]


def _error(ctx: Context, repo: str, message: str, check: str) -> None:
    try:
        ctx.error(NAME, repo, message, check=check)
    except TypeError:  # a Context from before errors could name a check
        ctx.error(NAME, repo, message)


def classify_alerts_error(exc: GHError) -> str:
    """'disabled', 'archived', 'no-access', or 'unknown' for a failed alerts read."""
    message = str(exc).lower()
    if exc.status == 403 and "dependabot alerts are disabled" in message:
        return "disabled"
    if exc.status == 403 and "archived" in message:
        return "archived"
    if exc.status == 404 or (
        exc.status == 403 and ("not accessible" in message or "must have" in message)
    ):
        return "no-access"
    return "unknown"


def summarize_alerts(alerts: list[Any], top: int) -> dict[str, Any]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    packages: dict[tuple[str, str], dict[str, Any]] = {}
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        advisory = alert.get("security_advisory") or {}
        vulnerability = alert.get("security_vulnerability") or {}
        raw = str(advisory.get("severity") or vulnerability.get("severity") or "").lower()
        severity = _ALERT_SEVERITY.get(raw, "medium")
        counts[severity] += 1
        package = (
            (alert.get("dependency") or {}).get("package") or vulnerability.get("package") or {}
        )
        name = str(package.get("name") or "unknown")
        ecosystem = str(package.get("ecosystem") or "unknown")
        entry = packages.setdefault(
            (ecosystem, name),
            {
                "package": name,
                "ecosystem": ecosystem,
                "alerts": 0,
                "worst": "low",
                "advisories": [],
            },
        )
        entry["alerts"] += 1
        if severity_rank(severity) > severity_rank(entry["worst"]):
            entry["worst"] = severity
        ghsa = advisory.get("ghsa_id")
        if ghsa and ghsa not in entry["advisories"]:
            entry["advisories"].append(ghsa)
    ranked = sorted(
        packages.values(),
        key=lambda p: (-severity_rank(p["worst"]), -p["alerts"], p["ecosystem"], p["package"]),
    )
    for entry in ranked:
        entry["advisories"] = sorted(entry["advisories"])[:5]
    total = sum(counts.values())
    worst = next((s for s in ("critical", "high", "medium", "low") if counts[s]), "low")
    return {
        "total": total,
        "by_severity": counts,
        "worst": worst,
        "packages": len(ranked),
        "top_packages": ranked[: max(0, top)],
    }


def _alerts_finding(ctx: Context, repo: Repo) -> Finding | None:
    limit = int(ctx.threshold("deps_alert_limit", 300))
    top = int(ctx.threshold("deps_top_packages", 5))
    url = f"{ctx.repo_url(repo.name)}/security/dependabot"
    try:
        alerts = ctx.gh.repo_paged(repo.name, "dependabot/alerts", {"state": "open"}, limit=limit)
    except GHError as exc:
        if exc.status not in (403, 404):
            raise
        kind = classify_alerts_error(exc)
        if kind == "disabled":
            return Finding(
                collector=NAME,
                repo=repo.name,
                key="alerts-disabled",
                severity="medium",
                title="Dependabot alerts are not enabled",
                detail=(
                    "GitHub reports Dependabot alerts are disabled for this repo, so a "
                    "vulnerable dependency raises no alert."
                ),
                evidence={"status": exc.status},
                url=f"{ctx.repo_url(repo.name)}/settings/security_analysis",
            )
        if kind == "archived":
            _error(ctx, repo.name, "Dependabot alerts not read: the repo is archived", "alerts")
        elif kind == "no-access":
            _error(
                ctx,
                repo.name,
                f"Dependabot alerts not read: the token cannot see them (HTTP {exc.status})",
                "alerts",
            )
        else:
            _error(
                ctx,
                repo.name,
                f"Dependabot alerts not read (HTTP {exc.status}), cannot tell whether they "
                f"are disabled or hidden from the token: {exc}",
                "alerts",
            )
        return None

    summary = summarize_alerts(alerts, top)
    if not summary["total"]:
        return None
    total = summary["total"]
    counts = summary["by_severity"]
    breakdown = ", ".join(
        f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low") if counts[s]
    )
    names = [p["package"] for p in summary["top_packages"]]
    more = summary["packages"] - len(names)
    detail = f"{breakdown}."
    if names:
        detail += f" Packages: {', '.join(names)}"
        detail += f", and {more} more." if more > 0 else "."
    if len(alerts) >= limit:
        detail += f" Only the first {limit} alerts were read."
    return Finding(
        collector=NAME,
        repo=repo.name,
        key="alerts",
        severity=summary["worst"],
        title=(
            f"{total} open Dependabot alert{'s' if total != 1 else ''} (worst: {summary['worst']})"
        ),
        detail=detail,
        evidence={**summary, "truncated": len(alerts) >= limit},
        url=url,
    )


def _collect_repo(ctx: Context, repo: Repo) -> list[Finding]:
    findings: list[Finding] = []
    for label, check, read in (
        ("config", "dependabot-config", _config_finding),
        ("alerts", "alerts", _alerts_finding),
    ):
        try:
            finding = read(ctx, repo)
        except GHError as exc:
            _error(ctx, repo.name, f"{label}: {exc}", check)
            continue
        except Exception as exc:  # noqa: BLE001 - one odd repo must not lose the rest
            _error(ctx, repo.name, f"{label}: {type(exc).__name__}: {exc}", check)
            continue
        if finding is not None:
            findings.append(finding)
    return findings


def collect(ctx: Context) -> list[Finding]:
    repos = list(ctx.repos)
    if not repos:
        return []
    workers = max(1, min(int(ctx.config.workers), 16))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda repo: _collect_repo(ctx, repo), repos))
    return [finding for result in results for finding in result]
