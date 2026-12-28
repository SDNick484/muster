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
record    Facts -> SQLite state -> Diff (new/persisting/resolved/unread/departed)
triage    Facts + Diff -> Brief                           budget-capped agent, read-only tools
report    Brief -> Markdown and one self-contained HTML file
file      Facts -> prompt issues (templates) -> GitHub    the only write; dry-run unless --yes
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
- "All clear" when a collector could not read something or did not run.
  Unread is reported as unread, and unread findings are never marked resolved.
- "Resolved" for anything that was not fixed. A finding whose repo left the
  fleet is closed as departed and reported as such.
- A green nightly job over a brief that read nothing. See exit codes.
- Any path by which text from a repo (PR title, CI log, file content) can
  cause a write or reach a third party. See Trust.

## Trust

The threat model: someone else controls pull request titles and bodies, issue
titles, branch names, workflow file names and contents, README text, CI logs,
and dependency names in a repo muster reads. Through them they may steer the
triage agent's tool calls and the text it drafts. Each point below says what
is enforced in code, and what rests on GitHub, the `gh` CLI, or the Agent SDK
behaving as they do today.

Reading GitHub (`muster.gh.GhCli`). Collectors and the agent's tools use
nothing else.

- Every request is `gh api --method GET`. There is no way to pass a verb.
- Every path passes `check_api_path`: it must be `user/repos`,
  `users/<owner>/repos`, or start with `repos/<owner>/<repo>` for the one
  configured owner; it may contain only URL-safe characters and well-formed
  `%XX` escapes; and it is refused if it contains `%2e`, or if any depth of
  percent-decoding yields a `.`, `..`, or empty segment or a backslash. That
  rules out full URLs (`gh` treats anything with `://` as one), a leading `-`,
  `{owner}` placeholders, and dot segments in any encoding.
- `file()` and `ls()` take plain paths and percent-encode every segment
  (`%` becomes `%25`), so a file name is never URL syntax. `check_repo_path`
  refuses control characters, backslashes, and segments that are, or decode
  at any depth to, `.` or `..` or something containing a slash. `ref` travels
  as a query value and must pass `check_ref`.
- Pagination uses only the query string of the `Link: rel="next"` header, on
  the path already checked, and refuses a next link that is not https on
  `api.github.com`.
- A refusal never quotes what it refused: the message is a fixed phrase and a
  length. Error text from `gh` is cut to one line without control characters.
- This rests on two things muster does not control: `gh` sending the path as
  given and putting `-f` fields in the query string of a GET, and GitHub
  resolving a path the way it did when this was checked against the live API
  (an encoded traversal that used to return another owner's file is now
  refused before `gh` runs, and its double-encoded form is a 404). The token
  is the backstop: give it read-only permissions and nothing else.

Other outbound requests. `ctx.http` reaches OSV only. Requests carry package
name, ecosystem, and version, never a repo name or the owner. Answers are
read up to a size cap.

The agent.

- It has no shell, no file tools, no web tools, and no write tools: only the
  six read-only tools, a PreToolUse hook that denies everything else, and a
  schema-validated Brief as its only output. This is configured through the
  Agent SDK; muster relies on the SDK honouring `allowed_tools`,
  `disallowed_tools`, and the hook.
- Tools refuse any repo not in tonight's facts, and refuse `%`, `?`, `#`,
  backslashes, and control characters in a repo or path before `GhCli` sees
  them.
- Text from a repository reaches the agent inside marked blocks: finding rows,
  tool results, and collector error notes. Outside them are muster's own
  sentences, counts, repo names (GitHub limits those to letters, digits, `.`,
  `-`, and `_`), and tool refusals and errors, which are fixed phrases, an
  echo of the argument the agent itself sent, or GitHub's error text reduced
  to a small character set and 200 characters. The marking is a
  convention the model is asked to respect. It is not what keeps an injection
  harmless; the missing tools are.
- So the worst a successful injection can do is make the brief wrong, or have
  the agent read a file in any fleet repo, private ones included, and repeat
  it in the brief. The brief stays on the machine and shows the deterministic
  finding list beside the agent's analysis. Nothing the agent writes reaches an
  issue.

Filing issues, the only write.

- Never unattended. `muster file` prints the plan and a digest of it;
  `muster file --yes --plan <digest>` reads the facts once, refuses unless the
  plan it would file has that digest, and files from that same plan.
- Every title and body passes the sanitizer in `muster.issues` (see Issues),
  which is fuzzed in the tests against a list of invariants. Whether GitHub
  treats the result as inert rests on GitHub's renderer: the zero-width space
  that breaks a mention, link, or tag is the same device the Markdown brief
  uses, and it was not exercised against GitHub here, since nothing may be
  created to try it.
- The text comes from templates (`muster.prompts`). Only names, versions, paths,
  and ids that match a narrow pattern with no spaces are put into them, so text
  from a repo or an advisory cannot give the coding agent orders.
- `plan_issues` blocks an issue for a public (or unknown) repo
  whose text names a private repo of the fleet as a whole word, and the CLI
  exits 1, unless `--allow-private-mentions` is passed. Visibility is as of
  the last full run.

Output.

- HTML: everything from GitHub or the agent is escaped, there are no scripts,
  and a CSP forbids external loads. Links go only to hosts in
  `muster.text.LINK_HOSTS` (github.com, osv.dev, docs.github.com); any other
  URL is shown as text.
- Markdown: untrusted text is escaped and has mentions, references, and bare
  URLs broken with a zero-width space.
- Terminal and CI log: every line the CLI prints that could carry text from a
  repo or the agent is one line, without control characters, with a leading
  `::` and any `##[` broken up, so GitHub Actions reads no workflow command
  from it. The headline, titles, and notes of a brief are one line each.

Hostile sizes. Workflows, lockfiles, requirements files, manifests, README,
and `dependabot.yml` over a size cap are skipped with a `ctx.error`, pinned
packages per repo are capped, and the patterns that read them are linear. The
caps are constants in each collector. `GhCli` still buffers a whole response
before the cap applies, bounded only by its 60 second timeout.

Privacy. State, config, facts, and briefs name real (possibly private) repos.
They live under `state_dir`, which is git-ignored. Tracked files and tests
use owner `octo` and repos like `widget`. The nightly workflow is an example
under `examples/`, not a workflow of this repo, so it cannot run here and
publish a brief.

## Data contract

`src/muster/models.py` is the contract: `Repo`, `Finding`, `CollectorError`,
`Facts`. Read it. Key rules:

- `Finding.id` is `collector:repo:key` and must be stable night to night.
- `Finding.evidence["group"]`, when set, names what several findings of one
  collector in one repo share (for vulns, `<ecosystem>/<package>`). They are
  recorded one by one and shown and counted as one unit (`models.units`): one
  row, counted once, at the worst member's severity. Every number a human
  reads (the brief, the CLI summary, the agent's opening message) counts
  units.
- `CollectorError(collector, repo, message, check=None)` says what could not
  be read. `repo` None means every repo. `check` None means everything that
  collector knows about the repo; a `check` narrows the error to the findings
  whose key equals it or starts with it followed by `-`, `:`, or `/`, so one
  failed endpoint does not shield the collector's other findings from being
  resolved. Collectors raise it with `ctx.error(NAME, repo, message, check=)`.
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
`get_paged(path, params, limit)` fetches only what `limit` needs: one request
of that size when it is 100 or less, otherwise page by page along the
`Link: rel="next"` header until the limit or the last page.

| name | covers |
|---|---|
| `ci` | Latest completed run of each workflow on the default branch is failing (high); how long it has been red; flaky workflows (runs in the last 14 days that passed only on a re-run attempt, or pass/fail alternation on the same commit); scheduled workflows GitHub has disabled for inactivity. |
| `backlog` | One finding per open PR worth a look, keyed `pr-<number>`, with `evidence.state` saying which kind: `ready` (green checks, no pending review, just waiting for a merge; low, medium when older than a week) or `stale` (older than a threshold; low). Open Dependabot PRs rolled up per repo; count of open `Prompt:` issues (info). |
| `deps` | Dependabot config absent or missing an ecosystem the repo actually uses (pip, npm, cargo, gomod, github-actions, docker) (low); open Dependabot alerts by severity when the API allows, and "alerts not enabled" when it does not (medium). `deps` is the only collector that reports the alerts switch. |
| `vulns` | Pinned dependencies resolved from lockfiles (`uv.lock`, `requirements*.txt` lines with `==`, `package-lock.json`, `Cargo.lock`) checked against OSV's batch API. Always one finding per (repo, package, advisory), severity from the advisory, with `package`, `ecosystem`, `installed`, `advisory`, `aliases`, and `group` in evidence. There is no roll-up finding: a count in a key would flap. The report groups by `group`. Repos with only unpinned requirements get one info finding saying they were not checkable. |
| `actions` | Workflow hardening: third-party actions not pinned to a full commit SHA (medium; first-party `actions/*` and `github/*` by tag are fine); no top-level or job-level `permissions:` (low); `pull_request_target` combined with a checkout of the PR head (high); `secrets.*` interpolated straight into `run:` (medium); README or docs claim a check (`pip-audit`, `ruff`, `mypy`, `pytest`) that no workflow runs (low). |
| `settings` | Default branch has neither branch protection nor a ruleset (medium on repos pushed in the last 30 days, else low); a protected branch that requires no status check; secret scanning or push protection off on a public repo (medium); open secret scanning alerts; no LICENSE on a public repo (info). |

Scoped errors use the key prefix of the check that failed, for example
`red`, `flaky`, `red:<workflow>`, `pr`, `pr-<number>`, `dependabot-prs`,
`prompt-issues`, `alerts`, `dependabot-config`, `no-branch-protection`,
`no-required-status-checks`, `secret-scanning-alerts`, `claim`, and for one
workflow file that could not be read or is too large, each of its keys
(`secrets-in-run/<file>` and so on).

One item must never cost a repo the rest. A string that came from a repo (a
file name from a listing, a path found in a workflow, an include in a
requirements file) is passed to `gh.file` or `gh.ls` inside a try of its own,
and a failure there is an error scoped as narrowly as the collector's keys
allow. `actions` does this per workflow file, `vulns` per file read, `deps`
per check. Error messages do not contain the name that failed when muster
itself refused it.

Discovery (`collect.discover_repos`) is part of the contract with state: a
repo missing from the fleet has its findings closed. So a listing that cannot
be trusted fails the run instead of shrinking the fleet. Only a 401, 403, or
404 that is not a rate limit on `user/repos` (a token that may not list its
own repos) falls back to public repos; a timeout, a server error, or a rate
limit raises. `include` (or `--repo`) naming a repo the listing does not
offer is a config error, and so is an empty fleet.

## Pacing (`muster.gh.Pacer`)

Every request made through one `GhCli` passes `Pacer.wait()` first. It has
two brakes, shared by all threads:

1. Spacing. With `github_calls_per_hour` set, requests are handed evenly
   spaced start times. Time a request takes counts toward the gap, and a slow
   stretch is never made up with a burst afterwards.
2. Reserve. Every 25 requests it reads GitHub's `rate_limit` endpoint (which
   costs nothing). Below `github_reserve`, every thread waits for the reset,
   at most three times per check, and says so on stderr.

A full run uses the configured pace. Partial runs, the triage agent's tools,
and issue planning are unspaced and honour the reserve only. If the allowance
cannot be read, requests carry on; hitting the limit anyway is still reported
by the collectors as "could not check", never as clean.

## State (`src/muster/state.py`)

SQLite at `state_dir/state.db`, WAL, schema version in `PRAGMA user_version`
with in-place migrations. Standard library only.

```python
@dataclass
class Diff:
    new: list[Finding]
    persisting: list[Finding]
    resolved: list[Finding]          # as last seen
    first_seen: dict[str, str]       # finding id -> ISO time first seen
    unread: list[Finding]            # known findings that could not be re-checked this run
    baseline: bool                   # first run recorded: "new" only for lack of a comparison
    departed: list[Finding]          # closed because their repo left the fleet; not fixes

class State:
    def __init__(self, path: Path) -> None            # creates or migrates the schema
    def record_run(self, facts: Facts, *, briefed: bool = True) -> Diff
    def mark_briefed(self, generated_at: str) -> None
    def latest_run(self) -> dict | None               # {"generated_at", "briefed"}
    def last_diff(self) -> Diff | None                # diff of the most recent run, for re-rendering
    def history(self, finding_id: str) -> dict | None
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

Resolution rule (`state.resolution`), for a finding that was open and that
this run did not report, first match wins:

1. Its repo is not in `facts.repos`: **departed**. Closed in the database
   (status `departed`), listed in `Diff.departed`, never in `resolved`. If the
   repo comes back with the finding, it is reported as new and keeps its
   original first-seen time.
2. Its collector is not in `facts.collectors_run`: **unread**. Still open.
3. A `CollectorError` covers it (same collector; `repo` None or equal; `check`
   None or a prefix of the key as described under Data contract): **unread**.
4. Otherwise this run could have seen it and did not: **resolved**.

A key can change without the problem changing: an advisory's canonical id
moves when a database adds an alias. When a would-be new finding and a
would-be resolved one share collector, repo, and `evidence.group`, and their
id sets (`advisory` plus `aliases`) intersect, the new one continues the old:
it keeps the first-seen time and is listed as persisting.

Ordering and collisions. Runs are recorded in time order: a run whose
`generated_at` is earlier than the latest stored one raises `StateError`. Each
run stores a digest of its Facts; recording the same Facts again returns the
stored Diff, and different Facts under an existing `generated_at` raise
`StateError` rather than being rendered against the other run's diff. A
second writer gets SQLite's "database is locked", which the CLI reports as
another run in progress.

Briefed runs. A run is recorded before its brief exists. The CLI records with
`briefed=False` and calls `mark_briefed` once the brief is rendered. If the
latest run was never briefed, the next `record_run` reports against the last
briefed run instead: what the lost run called new and is still present is new
again (with its true first-seen time), what it called new and is already gone
is not mentioned, what it resolved or departed is listed again unless it came
back, and a lost baseline stays a baseline.

## Accept rules (`src/muster/accept.py`)

`accept.apply(facts, diff, rules)` runs after `record_run` and before triage.
It returns copies of both without the findings an active rule covers, and
puts one `Accepted` per rule in `Diff.accepted` for the report. State never
sees a rule: accepted findings are recorded, aged, and resolved like any
other, so adding or removing a rule rewrites no history. The rules live in
the config, not the database, because the nightly job's config is versioned
and its database is a cache.

Safeguards: a rule names its collector, needs a reason, and covers nothing
above its `up_to` (default high). The brief lists every rule that holds
something back, and has a note for a snooze that ended and for a rule that
matched nothing. Resolved and departed findings are never held back. Exit code 3 is
decided on the unfiltered facts.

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
class Brief:
    mode: str                  # "agent" or "deterministic"
    headline: str              # one sentence
    summary: str               # a short paragraph
    items: list[BriefItem]     # most important first; groups related findings across repos
    notes: list[str]           # caveats: fallbacks, unread collectors, budget hit
    model: str | None = None
    cost_usd: float | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    turns: int = 0
    generated_at: str | None = None   # the run it describes; stamped by the CLI
    cost_unknown: bool = False        # an agent session ended without reporting its cost
    # to_dict / from_dict

def deterministic_brief(facts: Facts, diff: Diff) -> Brief
def run_triage(facts: Facts, diff: Diff, config: Config, gh: GH, *, use_agent: bool) -> Brief
```

`deterministic_brief` groups findings into items by family across repos: the
key up to its first `:` or `/`; `evidence.group` when present (one package's
advisories are one item); `evidence.state` for backlog pull requests. It says
"All clear" only when every known collector ran, nothing errored, and nothing
is unread. Departed findings get a note, not a place among the fixes.

`run_triage` with `use_agent=True` runs the Agent SDK agent and, on any
failure (SDK missing, no credentials, budget hit, timeout, invalid output),
returns the deterministic brief with a note saying why. It never raises for
those. A failed attempt that reported a cost carries it on the brief. One
that started and ended without a result (the wall-clock timeout, a dead CLI)
has no cost to report: token counts are accumulated from assistant messages
as they stream, the brief is marked `cost_unknown`, and the ledger gets a
zero-cost row of kind `triage-unpriced` so the gap is visible.

Before a full run starts the agent, `muster.gate.decide` says whether it is
worth it. It compares tonight with what was open at the last agent brief (one
row in the `agent_brief` table), by unit: a unit that brief did not cover, one
that is worse, or one that closed and came back is news. No news and a brief
younger than `agent_refresh_days` means `gate.carry`: a brief of mode
`carried`, with the old items that still have an open
finding, unedited and dated. The comparison is with the last agent brief, not
last night, so news the agent failed on is still news tomorrow. An agent run
that could pass `monthly_budget_usd` is not started; an earlier attempt of
unknown cost counts as `run_budget_usd`. Partial runs skip the news test, not
the budget.

The agent (Claude Agent SDK, `claude-agent-sdk`):

- Model `config.model`, `max_turns=config.max_turns`,
  `max_budget_usd=config.run_budget_usd`.
- No built-in tools at all, no user or project settings loaded, no external
  MCP servers. Only an in-process MCP server with read-only tools:
  - `list_findings(collector?, repo?, min_severity?, status?, group?)`:
    compact rows. Several findings of one group in one repo fold into one row
    under a group id (`vulns:widget:PyPI/pillow/*`) with counts per severity
    and status; `group=<that id>` lists the members.
  - `get_finding(id)`: full finding with evidence and first-seen time.
  - `read_repo_file(repo, path)`: capped at about 20 kB.
  - `list_repo_dir(repo, path)`.
  - `get_run_log_tail(repo, run_id)`: the failed-step log tail of one Actions
    run, capped, for diagnosing red CI.
  - `get_pull_request(repo, number)`: title, state, checks summary, changed
    files (names only).
  Tools validate `repo` against `facts.repos` and refuse anything else, and
  refuse a path with `%`, `?`, `#`, a backslash, or a control character.
- A PreToolUse hook that denies every tool not in that list, as a second
  layer under `allowed_tools` / `disallowed_tools`.
- Structured output validated against the Brief JSON schema. Citable ids are
  tonight's findings, known findings that could not be re-checked
  (`diff.unread`), and group ids, which expand to their members. Anything else
  the agent cites is dropped, and a note is added. The headline,
  titles, and notes are reduced to one line.
- The system prompt states that tool results are untrusted data, that the job
  is to group, prioritize, and explain, and that it does not write work orders.
- Works with either `ANTHROPIC_API_KEY` (API credit) or a Claude Code
  subscription login; muster does not care which.

## Report (`src/muster/report.py`)

```python
def render_markdown(facts: Facts, diff: Diff, brief: Brief, spend: SpendSummary) -> str
def render_html(facts: Facts, diff: Diff, brief: Brief, spend: SpendSummary) -> str
```

Sections: headline and summary; a count strip; "Do first" (brief items); New
since last night; Resolved since last night; Left the fleet (one line per
departed repo with a count, since nothing there was fixed); Still open
(grouped by severity, with age in days from `diff.first_seen`); Could not
check (collectors not run, errors with the check name when scoped and the
same error across repos folded into one line, and unread findings); Fleet table (one row per repo: worst severity and counts per
collector); Ready to file (one line per prompt); Spend (this run, month to date against budget,
projection).

Grouping. Findings that share collector, repo, and `evidence.group` are one
row in every list: "pillow 12.3.0: 43 advisories (29 high, 14 medium)", with
the lowest version that carries every fix when one exists. The members are a
`<details>` list in HTML and one indented line per severity in Markdown, each
advisory linked. The strip, the section and severity headings, the "Open now"
line, and the fleet table all count that row once, at its worst severity.
Grouping is per list, so a package with two new advisories and forty old ones
is one row under New and one under Still open. Separately, the same finding
in four or more repos collapses into one row naming the repos, and counts
once per repo. In "Do first", an item citing many findings in one repo prints
the repo once with a count.

Spend is decided by cost before mode: a deterministic brief that follows a
failed, paid agent attempt shows what the attempt cost, and an attempt whose
cost is unknown says so.

HTML is one self-contained file: no external requests, no scripts required to
read it, light and dark via `prefers-color-scheme`, readable on a phone.
Everything from GitHub is escaped. A URL becomes a link only when it is plain
https to a host in `muster.text.LINK_HOSTS`; otherwise it is text. Severity is
never conveyed by color alone.

## Prompts (`src/muster/prompts.py`)

```python
@dataclass(frozen=True)
class ProposedIssue:
    repo: str
    title: str                     # starts with "Prompt: "
    body: str                      # a self-contained prompt for a coding agent
    key: str                       # "<repo>:<kind of fix>", what the marker is made from
    finding_ids: tuple[str, ...]
    severity: str                  # of the worst finding it would fix
    branch: str                    # the default branch
    fix: openwork.Fix | None       # how to tell that the work is done

def draft(facts: Facts, min_severity: str = "medium") -> list[ProposedIssue]
```

Deterministic. One prompt per repo and kind of fix: `vulns` (packages with a
fixed version, by unit), `ci:red:<workflow>`, `actions:unpinned-actions`,
`actions:missing-permissions`, and `deps:dependabot-config`. Each body has the
header lines and sections the issue queue reads (Suggested model, Runs after,
Needs the owner, Reserves; Goal, Why, What to build, Tests and docs, Done when).

- The key does not depend on tonight's findings, so an open issue still matches
  after one more advisory appears.
- An advisory with no fix does not raise a prompt's severity, and a package with
  none is only mentioned.
- Flaky CI is left out: the evidence says that it happens, not what to change.
- Exploitable workflow findings are left out, because an issue on a public repo
  would disclose them.
- The agent used to draft these. On its first run in Actions it drafted none out
  of seven candidates, and what it wrote had to be treated as hostile.

## Open work (`src/muster/openwork.py`)

Each prompt carries a `Fix`: the files it is about, and a function that says
whether the problem is gone, given a reader for one commit. `OpenWork.status`
runs it on the default branch and then on the head of each open pull request
that changes one of those files. It uses the collectors' own parsers.

- Only a full fix skips a prompt. A file that is missing or does not parse is no
  proof of one.
- A pull request counts only when its head is in the same repo, since anyone can
  open one from a fork and it would otherwise hold back an issue.
- A red workflow is looked up by its latest decisive run on the default branch,
  leaving out `pull_request` events, whose branch name a fork chooses.
- A read that fails stops the plan, as it does for the list of open issues.

## Issues (`src/muster/issues.py`)

```python
@dataclass
class PlannedIssue:
    repo: str
    title: str
    body: str            # ends with the marker line
    marker: str          # <!-- muster:<sha1 of the draft's key, first 12> -->
    existing_url: str | None   # set when an open issue already carries the marker or the same title
    visibility: str = "unknown"   # of the target: "public", "private", or "unknown"
    blocked: str | None = None    # why it will not be filed, when it will not
    done: str | None = None       # why there is nothing left to file
    overlaps: tuple[str, ...] = ()   # open pull requests on the same files

def plan_issues(proposals: Iterable[ProposedIssue], gh: GH, repos: Iterable[Repo] | None = None, *,
                allow_private_mentions: bool = False) -> list[PlannedIssue]
def plan_digest(planned: Iterable[PlannedIssue], owner: str) -> str
def file_issues(planned: list[PlannedIssue], owner: str, *, yes: bool, runner=subprocess.run) -> list[str]
```

`plan_issues` is read-only. `repos` is the fleet from `facts.json`: it gives
each target's visibility and the private names. An issue whose target is not
known to be private is blocked when its title or body names a private repo
as a whole word, in any case, and every issue is blocked when `repos` is None
or the target is not in it. A repo with issues turned off (HTTP 410) blocks its
own drafts only. `plan_digest` is the first 16 hex characters of a
sha256 over the owner and, in order, the repo, title, and body of every issue
that would be created. `file_issues` with `yes=False` only prints: each
target with its visibility, each body line behind a `  | ` prefix, and blocked
issues loudly on both streams. With `yes=True` it runs `gh issue create` for
entries without `existing_url`, `blocked`, or `done`, one at a time, stops at the first
failure, and returns the URLs it created. It is the only code in the package
that writes to GitHub.

The sanitizer (`sanitize`, applied to titles and bodies) does not parse
Markdown, because every bypass of the version that tried was a way to look
like code to muster and not to GitHub. In order:

1. Control and invisible characters are removed; en and em dashes become a
   hyphen or a comma.
2. Until nothing changes: HTML comments are removed, tags of HTML elements
   are removed with their text kept, images become their alt text, and links
   that leave the repo become `text (url)` when the URL is allowed and `text`
   when it is not. Allowed means plain https to github.com under the fleet
   owner or `/advisories`, osv.dev, or docs.github.com
   (`muster.text.issue_link_allowed`).
3. Then, everywhere, code included, a zero-width space breaks every sequence
   GitHub could still act on: `<` before a letter, `/`, `!`, or `?`; `&`
   before a character reference; `![`, `](`, and `]:`; a fence that renders
   (mermaid, geojson, topojson, stl, math); `owner/repo#n` for another owner;
   every `@`; every URL that is not allowed, and `www.`.

Bare `#123` stays. Code survives as text: it reads the same, with an
invisible character inside the sequences above. One token is left exactly as
typed, because a coding agent copies it into a workflow where an invisible
character is a broken ref: `owner/action@v4` or `owner/action@<40 hex>`, with
a letter or digit right before the `@`. GitHub starts no mention after a word
character, and what follows the `@` must be a version or a full commit hash,
so it cannot name a person of an attacker's choosing.

## CLI (`src/muster/cli.py`)

```
muster collect [--only ci,vulns] [--repo NAME ...]     write state_dir/collect/facts.json
muster list [MATCH]                                    ids of the last run's findings
muster run [--no-agent | --agent] [--only ...] [--repo ...]      collect + record + triage + report
muster report                                          re-render the last full run
muster file [MATCH] [--min-severity S]                 draft prompt issues, print them and a digest
muster file --yes --plan DIGEST                        create exactly the plan with that digest
            [--allow-private-mentions]                 do not block issues that name a private repo
muster spend                                           the spend ledger
```

Outputs of a full run, under `state_dir`: `facts.json`, `brief.json`,
`briefs/YYYY-MM-DD.md`, `briefs/YYYY-MM-DD.html`, `latest.md`, `latest.html`,
`state.db`. These always describe the same run: the latest full one.

A partial run (`--only` or `--repo`) writes `facts.json`, `brief.json`,
`latest.md`, `latest.html`, and a scratch `state.db` (recreated each time)
under `state_dir/partial/` and touches none of the files above, so it cannot
resolve what it did not look at and `report` and `file` never see it. Its
model spend, if any, goes to the one ledger in the main `state.db`.
`muster collect` writes only `collect/facts.json`.

Order of a run, chosen so a crash at any point loses no news: collect; record
with `briefed=False`; write `facts.json`; triage (any exception falls back to
the deterministic brief); record spend; write `brief.json` stamped with the
run's `generated_at`; render; `mark_briefed`. A render failure exits 1 and
leaves `brief.json`. `muster report` refuses when `facts.json` is not the
latest recorded run, and when the brief for that run is missing or belongs to
another run it rebuilds a deterministic one from the stored diff.

Exit codes:

| code | meaning |
|---|---|
| 0 | done |
| 1 | the command could not do what was asked: nothing to render or file, `report` refused mismatched facts, `file` blocked an issue that names a private repo or whose repo has issues off, `file --yes` had no `--plan` or one that no longer matches (nothing is created), `file --yes` created fewer issues than planned, rendering failed |
| 2 | the run could not start or be recorded, and nothing was: config, repo listing, a named repo outside the fleet, `StateError`, a locked database |
| 3 | `run` wrote the brief but it is blind: some collector has an error with `repo` None and `check` None, or there are no findings and an error against every collector on every repo |

## Running it

Primary: a scheduled GitHub Actions workflow in a private repo holding
`muster.yaml`, with a fine-grained read-only PAT and an API key as secrets,
state in the Actions cache, and the brief as an artifact and job summary.
`examples/nightly.yml` is that workflow, kept outside `.github/workflows` so
it never runs in muster's own repo. The two tokens are in the environment of
the one step that runs muster, not of the step that installs it. The install
source is a repository variable pinned to a ref. Dependencies, and the build
backend, come from `examples/requirements.txt`, which `scripts/lock.sh`
generates and CI checks, installed with `pip install --require-hashes`. The
file has that name so that muster's own `vulns` collector reads it in the
private repo. Requests are not spaced there (`MUSTER_PACE`, 0 by default),
because a sleeping job uses Actions minutes; the reserve still applies.
The job refuses to
run without a restored `state.db` unless asked to bootstrap, because a cache
miss would otherwise become a new, empty history. It publishes the brief and
then fails on exit code 3. Check runs cannot be granted to a fine-grained PAT;
pull requests whose checks cannot be read are reported with checks unknown.
Secondary: cron on any machine with `gh` and a Claude Code login.
