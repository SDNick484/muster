"""Configuration: one YAML file, every key optional except the owner.

The file names real repos, so it is git-ignored. See config.example.yaml.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from muster.models import SEVERITIES

ALL_COLLECTORS = ("ci", "backlog", "deps", "vulns", "actions", "settings")


class ConfigError(Exception):
    pass


@dataclass
class Config:
    owner: str
    # Repo selection.
    include: list[str] = field(default_factory=list)  # if set, only these
    exclude: list[str] = field(default_factory=list)
    include_forks: bool = False
    include_archived: bool = False
    pushed_within_days: int = 365  # skip repos untouched for longer; 0 = no limit
    # Collectors.
    collectors: list[str] = field(default_factory=lambda: list(ALL_COLLECTORS))
    workers: int = 8
    # Being a good neighbour to whatever else uses the same GitHub token.
    # A full run is several hundred requests against a 5000/hour allowance.
    github_calls_per_hour: int = 400  # spread a full run over time; 0 = no spacing
    github_reserve: int = 1500  # requests always left for other work; 0 = no check
    # Collector thresholds. Collectors read these with .get() and a default,
    # so a new threshold never needs a schema change here.
    thresholds: dict[str, Any] = field(default_factory=dict)
    # Findings to leave out of the brief: raw entries here, checked at load.
    # See muster.accept for the format, and accept_rules() for the result.
    accept: list[Any] = field(default_factory=list)
    # Triage agent.
    model: str = "claude-sonnet-5-5"
    max_turns: int = 40
    run_budget_usd: float = 1.50
    monthly_budget_usd: float = 100.0  # no agent run that could pass it; 0 = no cap
    # When a full run is worth the agent (see muster.gate).
    agent_min_severity: str = "medium"  # news below this does not wake it
    agent_refresh_days: int = 7  # run anyway when its last brief is this old; 0 = never
    # Where state.db, facts, and briefs go.
    state_dir: Path = Path("state")

    def threshold(self, name: str, default: Any) -> Any:
        return self.thresholds.get(name, default)

    def accept_rules(self) -> list[Any]:
        from muster.accept import RuleError, parse_rules

        try:
            return parse_rules(self.accept, ALL_COLLECTORS)
        except RuleError as exc:
            raise ConfigError(str(exc)) from exc


def load_config(path: str | os.PathLike[str] | None = None) -> Config:
    """Load muster.yaml (or $MUSTER_CONFIG, or `path`).

    With no file at all, $MUSTER_OWNER alone is enough to run with defaults.
    """
    chosen = Path(path or os.environ.get("MUSTER_CONFIG") or "muster.yaml")
    raw: dict[str, Any] = {}
    if chosen.exists():
        loaded = yaml.safe_load(chosen.read_text()) or {}
        if not isinstance(loaded, dict):
            raise ConfigError(f"{chosen}: expected a mapping at the top level")
        raw = loaded
    elif path:
        raise ConfigError(f"{chosen}: no such file")

    owner = raw.pop("owner", None) or os.environ.get("MUSTER_OWNER")
    if not owner:
        raise ConfigError("no owner: set `owner:` in muster.yaml or $MUSTER_OWNER")

    known = set(Config.__dataclass_fields__) - {"owner"}
    unknown = set(raw) - known
    if unknown:
        raise ConfigError(f"{chosen}: unknown keys: {', '.join(sorted(unknown))}")

    cfg = Config(owner=str(owner), **raw)
    cfg.state_dir = Path(os.environ.get("MUSTER_STATE_DIR") or cfg.state_dir)
    bad = [c for c in cfg.collectors if c not in ALL_COLLECTORS]
    if bad:
        raise ConfigError(f"unknown collectors: {', '.join(bad)}")
    if cfg.agent_min_severity not in SEVERITIES:
        raise ConfigError(f"agent_min_severity must be one of {', '.join(SEVERITIES)}")
    cfg.accept_rules()  # a bad rule stops the run here, not after an hour of collecting
    return cfg
