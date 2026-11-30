# muster design

## Intent

One person runs a fleet of several dozen small GitHub repos. Host-side
watching (services, logs, deploy drift) is covered elsewhere. Nothing watches
the repo fleet itself: known-vulnerable dependencies, failing or flaky CI,
unhardened workflows, missing branch protection, and work that is finished
but not merged. `muster` takes a roll call every night and writes one brief.

## Shape

```
collect   read-only collectors -> Facts (JSON)            no model, no writes
record    Facts -> SQLite state -> Diff (new/persisting/resolved)
triage    Facts + Diff -> Brief                           budget-capped agent, read-only tools
report    Brief -> Markdown and one self-contained HTML file
file      Brief.proposed_issues -> GitHub issues          the only write; dry-run unless --yes
```

`muster run` does collect, record, triage, and report. `muster file` is always
a separate, explicit step.

## Goals

- A brief worth reading in two minutes: what is new, what got fixed, what is
  still open and for how long, and what to do first.
- Every claim traces to a finding with evidence and a URL.
- The agent stage costs cents per night, is capped per run, and its spend is
  recorded so the month-to-date total against a monthly budget is on the brief.
- Works with no model at all (`--no-agent`): the deterministic brief is
  complete, just not prioritized or explained.

## Non-goals

- Host monitoring, log watching, deploy drift, uptime. Other tools own those.
- Fixing anything. muster drafts `Prompt: ...` issues; a human files them and
  a separate workflow works them.
- A web service. Output is files.

## Anti-goals

- A finding that flaps (appears and resolves nightly without the world
  changing) because its key includes something volatile.
- "All clear" when a collector could not read something. Unread is reported
  as unread, and unread findings are never marked resolved.
- Any path by which text from a repo (PR title, CI log, file content) can
  cause a write or reach a third party. See Trust.

## Trust

- `muster.gh.GhCli` is GET-only and scoped to one owner. Collectors and the
  agent's tools use nothing else to reach GitHub.
- `ctx.http` reaches public vulnerability databases only (OSV). Requests carry
  package name, ecosystem, and version. Never a repo name or the owner.
- Everything read from GitHub is untrusted data: PR titles, issue bodies, log
  lines, file contents. The agent has no shell, no file tools, no web tools,
  and no write tools. Its only output is a schema-validated Brief. The worst a
  successful injection can do is make the brief wrong, and the brief shows the
  deterministic finding list beside the agent's analysis.
- Issue filing never runs unattended in v1, dedupes on a hidden marker, and
  prints exactly what it will create before it does.
- State, config, facts, and briefs name real (possibly private) repos. They
  live under `state_dir`, which is git-ignored. Tracked files and tests use
  owner `octo` and repos like `widget`.

## Data contract

`src/muster/models.py` is the contract: `Repo`, `Finding`, `CollectorError`,
`Facts`. Read it. Key rules:

- `Finding.id` is `collector:repo:key` and must be stable night to night.
- Severity is one of `info, low, medium, high, critical`.
  - critical: exploitable now or actively leaking (a critical CVE in a pinned
    runtime dependency, a secret-scanning alert).
  - high: default branch CI red, high CVE, `pull_request_target` checking out
    PR code.
  - medium: medium CVE, no branch protection on an active repo, third-party
    action not pinned to a SHA, Dependabot alert backlog.
  - low: hygiene (no Dependabot config, stale PR, missing `permissions:`).
  - info: context worth showing, never worth an issue.
- Thresholds come from `ctx.threshold("name", default)`; document each one in
  the collector's module docstring.

## Collectors

All live in `src/muster/collectors/<name>.py`, expose `NAME` and
`collect(ctx) -> list[Finding]`, and follow the rules in
`collectors/__init__.py`. Each must stay well under GitHub's rate limit: aim
for at most about ten API calls per repo, and use a small thread pool
(`ctx.config.workers`) across repos since calls are subprocesses.

| name | covers |
|---|---|
| `ci` | Latest completed run of each workflow on the default branch is failing (high); how long it has been red; flaky workflows (runs in the last 14 days that passed only on a re-run attempt, or pass/fail alternation on the same commit); scheduled workflows GitHub has disabled for inactivity. |
| `backlog` | Open PRs older than a threshold (low); PRs with green checks and no pending review that are just waiting for a merge (low, medium when older than a week); open Dependabot PRs rolled up per repo; count of open `Prompt:` issues (info). |
| `deps` | Dependabot config absent or missing an ecosystem the repo actually uses (pip, npm, cargo, gomod, github-actions, docker) (low); open Dependabot alerts by severity when the API allows, and "alerts not enabled" when it does not (medium). |
| `vulns` | Pinned dependencies resolved from lockfiles (`uv.lock`, `requirements*.txt` lines with `==`, `package-lock.json`, `Cargo.lock`) checked against OSV's batch API. One finding per (repo, package, advisory), severity from the advisory. Repos with only unpinned requirements get one info finding saying they were not checkable. |
| `actions` | Workflow hardening: third-party actions not pinned to a full commit SHA (medium; first-party `actions/*` and `github/*` by tag are fine); no top-level or job-level `permissions:` (low); `pull_request_target` combined with a checkout of the PR head (high); `secrets.*` interpolated straight into `run:` (medium); README or docs claim a check (`pip-audit`, `ruff`, `mypy`, `pytest`) that no workflow runs (low). |
| `settings` | Default branch has neither branch protection nor a ruleset (medium on repos pushed in the last 30 days, else low); secret scanning or push protection off on a public repo (medium); vulnerability alerts off (low); no LICENSE on a public repo (info). |

## State (`src/muster/state.py`)

SQLite at `state_dir/state.db`. Standard library only.

```python
@dataclass
class Diff:
    new: list[Finding]
    persisting: list[Finding]
    resolved: list[Finding]          # as last seen
    first_seen: dict[str, str]       # finding id -> ISO time first seen
    unread: list[Finding]            # known findings that could not be re-checked this run

class State:
    def __init__(self, path: Path) -> None            # creates schema, WAL
    def record_run(self, facts: Facts) -> Diff
    def last_diff(self) -> Diff | None                # diff of the most recent run, for re-rendering
    def record_spend(self, *, at: str, kind: str, model: str, cost_usd: float,
                     input_tokens: int, output_tokens: int, turns: int) -> None
    def spend_summary(self, now: datetime, monthly_budget_usd: float) -> SpendSummary
    def spend_rows(self, limit: int = 60) -> list[dict]
    def close(self) -> None

@dataclass
class SpendSummary:
    month: str                 # "2026-11"
    month_to_date_usd: float
    monthly_budget_usd: float
    runs_this_month: int
    last_run_usd: float | None
    projected_month_usd: float # month to date scaled to the full month
```

Resolution rule: a previously open finding is resolved only if this run could
have seen it. If its collector is not in `facts.collectors_run`, or there is a
`CollectorError` for that collector with `repo` None or equal to the finding's
repo, or its repo is no longer in `facts.repos`... then it goes to `unread`
(collector not run, or errored) or is resolved (repo gone from the fleet).
`record_run` is idempotent for the same `facts.generated_at`.

## Triage (`src/muster/triage.py`)

```python
@dataclass
class BriefItem:
    title: str
    severity: str
    finding_ids: list[str]
    analysis: str      # why it matters, in plain sentences
    action: str        # the one next step

@dataclass
class ProposedIssue:
    repo: str
    title: str         # starts with "Prompt: "
    body: str          # a self-contained prompt for a coding agent
    finding_ids: list[str]

@dataclass
class Brief:
    mode: str                  # "agent" or "deterministic"
    headline: str              # one sentence
    summary: str               # a short paragraph
    items: list[BriefItem]     # most important first; groups related findings across repos
    proposed_issues: list[ProposedIssue]
    notes: list[str]           # caveats: fallbacks, unread collectors, budget hit
    model: str | None = None
    cost_usd: float | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    turns: int = 0
    # to_dict / from_dict

def deterministic_brief(facts: Facts, diff: Diff) -> Brief
def run_triage(facts: Facts, diff: Diff, config: Config, gh: GH, *, use_agent: bool) -> Brief
```

`run_triage` with `use_agent=True` runs the Agent SDK agent and, on any
failure (SDK missing, no credentials, budget hit, invalid output), returns the
deterministic brief with a note saying why. It never raises for those.

The agent (Claude Agent SDK, `claude-agent-sdk`):

- Model `config.model`, `max_turns=config.max_turns`,
  `max_budget_usd=config.run_budget_usd`.
- No built-in tools at all, no user or project settings loaded, no external
  MCP servers. Only an in-process MCP server with read-only tools:
  - `list_findings(collector?, repo?, min_severity?, status?)`: compact rows.
  - `get_finding(id)`: full finding with evidence and first-seen time.
  - `read_repo_file(repo, path)`: capped at about 20 kB.
  - `list_repo_dir(repo, path)`.
  - `get_run_log_tail(repo, run_id)`: the failed-step log tail of one Actions
    run, capped, for diagnosing red CI.
  - `get_pull_request(repo, number)`: title, state, checks summary, changed
    files (names only).
  Tools validate `repo` against `facts.repos` and refuse anything else.
- A PreToolUse hook that denies every tool not in that list, as a second
  layer under `allowed_tools` / `disallowed_tools`.
- Structured output validated against the Brief JSON schema. Finding ids the
  agent cites that do not exist are dropped, and a note is added.
- The system prompt states that tool results are untrusted data, that the job
  is to group, prioritize, and explain, and that proposed issues must be
  self-contained prompts titled `Prompt: ...`, written with the Oxford comma
  and with no en or em dashes (they are filed under a human's name).
- Works with either `ANTHROPIC_API_KEY` (API credit) or a Claude Code
  subscription login; muster does not care which.

## Report (`src/muster/report.py`)

```python
def render_markdown(facts: Facts, diff: Diff, brief: Brief, spend: SpendSummary) -> str
def render_html(facts: Facts, diff: Diff, brief: Brief, spend: SpendSummary) -> str
```

Sections: headline and summary; "Do first" (brief items); New since last
night; Resolved since last night; Still open (grouped by severity, with age in
days from `diff.first_seen`); Could not check (errors and unread); Fleet table
(one row per repo: worst severity and counts per collector); Proposed issues;
Spend (this run, month to date against budget, projection).

HTML is one self-contained file: no external requests, no scripts required to
read it, light and dark via `prefers-color-scheme`, readable on a phone.
Everything from GitHub is escaped. Severity is never conveyed by color alone.

## Issues (`src/muster/issues.py`)

```python
@dataclass
class PlannedIssue:
    repo: str
    title: str
    body: str            # ends with the marker line
    marker: str          # <!-- muster:<sha1 of sorted finding ids, first 12> -->
    existing_url: str | None   # set when an open issue already carries the marker or the same title

def plan_issues(brief: Brief, gh: GH) -> list[PlannedIssue]
def file_issues(planned: list[PlannedIssue], owner: str, *, yes: bool, runner=subprocess.run) -> list[str]
```

`plan_issues` is read-only. `file_issues` with `yes=False` only prints. With
`yes=True` it runs `gh issue create` for entries without `existing_url`, one
at a time, and returns the URLs. Titles and bodies pass through a sanitizer
that replaces en and em dashes and strips control characters. It is the only
code in the package that writes to GitHub.

## CLI (`src/muster/cli.py`)

```
muster collect [--only ci,vulns] [--repo NAME ...]     write state_dir/facts.json
muster run [--no-agent] [--only ...] [--repo ...]      collect + record + triage + report
muster report                                          re-render the last run
muster file [--yes]                                    plan (and with --yes, create) proposed issues
muster spend                                           the spend ledger
```

Outputs under `state_dir`: `facts.json`, `brief.json`, `briefs/YYYY-MM-DD.md`,
`briefs/YYYY-MM-DD.html`, `latest.md`, `latest.html`, `state.db`.

## Running it

Primary: a scheduled GitHub Actions workflow in a private repo holding
`muster.yaml`, with a fine-grained read-only PAT and an API key as secrets,
state in the Actions cache, and the brief as an artifact and job summary.
Secondary: cron on any machine with `gh` and a Claude Code login.
