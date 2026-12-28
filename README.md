# muster

A nightly roll call for a fleet of GitHub repos.

If you maintain a few dozen small repos, the things that go wrong are quiet:
a lockfile pins a package with a critical advisory, a scheduled CI job has
been red for three weeks, a workflow runs a third-party action from a branch,
a green pull request sits unmerged. `muster` reads every repo each night,
keeps track of what is new and what got fixed, and writes one brief that says
what to do first.

```
collect   read-only collectors -> facts                 no model, no writes
record    facts -> SQLite -> new / still open / resolved / could not check
triage    a budget-capped agent with six read-only tools writes the brief
report    Markdown and one self-contained HTML file
file      findings -> "Prompt: ..." issues on GitHub    from templates, only when you say --yes
```

## What it checks

| Collector | Looks for |
|---|---|
| `ci` | Default-branch workflows whose latest run failed and how long they have been red, flaky workflows, and scheduled workflows GitHub disabled for inactivity. |
| `backlog` | Pull requests that are green and just waiting for a merge, stale pull requests, Dependabot pull requests piling up, and the open `Prompt:` issue queue. |
| `deps` | Missing or incomplete Dependabot config, open Dependabot alerts, and alerts switched off. |
| `vulns` | Pinned dependencies in `uv.lock`, `requirements*.txt`, `package-lock.json`, and `Cargo.lock`, checked against [OSV](https://osv.dev). One finding per advisory, shown and counted as one line per package. Repos with nothing pinned are reported as not checked, never as clean. |
| `actions` | Third-party actions not pinned to a commit SHA, missing `permissions:`, `pull_request_target` with a checkout of the PR head, secrets or untrusted event text interpolated into `run:`, and README claims ("we run pip-audit in CI") that no workflow backs up. |
| `settings` | Unprotected default branches, secret scanning and push protection off on public repos, open secret scanning alerts, and missing licenses. |

## Install

```sh
git clone https://github.com/OWNER/muster && cd muster
python -m venv .venv
.venv/bin/pip install -e ".[agent]"
cp config.example.yaml muster.yaml
vim muster.yaml            # set owner:
```

It needs the [`gh`](https://cli.github.com) CLI, logged in as someone who can
read the repos. The `agent` extra pulls in the Claude Agent SDK; without it
(or with `--no-agent`) you get a complete brief with templated advice.

## Use

```sh
muster run                 # collect, record, triage, write the brief
muster run --no-agent      # same, no model
muster run --agent         # same, with the agent even if nothing is new
muster run --only vulns --repo widget    # a partial look; see below
muster collect             # facts only, to state/collect/facts.json
muster report              # re-render the last full run
muster file                # show the prompt issues the findings call for, and a digest
muster file --yes --plan DIGEST    # create exactly what that dry run showed
muster list 'vulns:*'      # finding ids of the last full run, for accept rules
muster spend               # what the agent has cost this month
```

Output lands in `state/` (configurable): `latest.md`, `latest.html`, dated
copies under `briefs/`, `facts.json`, `brief.json`, and `state.db`.

A run with `--only` or `--repo` is a partial look. It writes its own
`facts.json`, `brief.json`, `latest.md`, `latest.html`, and a scratch
`state.db` under `state/partial/`, and leaves the nightly files and history
alone, so `muster report` and `muster file` always act on the last full run.
The one thing it shares is the spend ledger.

### What the brief counts

A finding that could not be re-checked is never called resolved: it is listed
under "Could not check" and stays open. A finding whose repo is no longer in
the fleet (archived, renamed, excluded, or idle past `pushed_within_days`) is
closed and listed under "Left the fleet", not under "Resolved". Several
advisories against one package in one repo are one line and count once, at
the worst severity, with the advisories listed underneath.

### Accepting and snoozing

Some findings are decisions, not problems. List them in `muster.yaml`:

```yaml
accept:
  - match: "settings:*:no-branch-protection"
    reason: Solo repos, I push to main
  - match: "vulns:widget:npm/vite/*"
    reason: Development only, waiting for the next major
    until: 2027-03-01     # back in the brief on this day
    up_to: medium         # default high; anything worse still shows
```

`muster list` prints the id of every finding from the last run, and `muster
list 'settings:*'` shows what a pattern would match. `muster report` then
renders the last brief again with the new rules, without collecting anything.

Accepted findings leave the lists, the counts, and what the agent reads, and
the brief ends with one line per rule saying how many it holds back and why.
They are still recorded, so their age is right if they return. The brief also
says when a snooze has ended and when a rule no longer matches anything. A
critical finding always shows unless its rule says `up_to: critical`.

### Filing prompt issues

`muster file` turns the findings of the last full run into issues titled
`Prompt: ...`, each one a complete briefing for a coding agent. They come from
templates, so they cost nothing and read the same every time.

There is one issue per repo and kind of fix, and only for what a pull request
can fix:

| Prompt | From |
|---|---|
| Upgrade the packages that have a fixed version | `vulns` |
| Get a red workflow green, after ruling out a transient failure | `ci` |
| Pin third-party actions to commit SHAs | `actions` |
| Give every workflow a `permissions:` block (low) | `actions` |
| Add, extend, or repair the Dependabot config (low) | `deps` |

```sh
muster file                                # medium and worse
muster file 'vulns:*'                      # only findings whose id matches
muster file '*:widget:*' --min-severity low
```

Accepted findings are left out. An issue that is already open is not filed
again, even when more advisories have turned up since. The brief lists what the
findings call for under "Ready to file".

`muster file` also checks whether the work is already done or under way. It
reads the files themselves, because a title proves nothing:

- Fixed on the default branch since the run, or, for a red workflow, green
  since: skipped.
- Fixed in full by an open pull request from a branch of the same repo:
  skipped, with a link. This includes Dependabot's. Pull requests from forks do
  not count.
- An open pull request changes the same files but leaves some of it: still
  filed, with a note in the plan.

It cannot tell whether a pull request will turn a red workflow green, so read
the open ones before filing that prompt.

A workflow that attackers could exploit (script injection, or a checkout of a
pull request's head) gets no issue: on a public repo that would announce the
hole before it is closed. It stays in the brief.

### Sharing the GitHub allowance

A full run over a few dozen repos is several hundred GitHub requests, and
GitHub allows a token 5000 an hour for everything it does. `muster` is built
to stay out of the way:

- `github_calls_per_hour` (default 400) spaces a full run's requests evenly,
  so it trickles along for an hour or so instead of arriving in one burst.
- `github_reserve` (default 1500) is what it always leaves for other work.
  When fewer requests remain in the hour, it pauses until the allowance
  resets and then carries on.

`muster run --pace 0` goes flat out for one run, and `--pace N` sets any other
rate. A partial look (`--only`, `--repo`) is a handful of requests and is not
spaced. The reserve applies in every case, including the agent's tools.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Done. |
| 1 | The command could not do what was asked: nothing to render or file yet, `report` found a `facts.json` that is not the latest recorded run, `file` blocked an issue because it names a private repo or its repo has issues turned off, `file --yes` was given no `--plan` digest or one that no longer matches, `file --yes` could not create every issue, or the brief could not be rendered (`brief.json` is written; `muster report` renders it). |
| 2 | The run could not start or be recorded, and nothing was: bad config, the repo list could not be read (timeout, server error, rate limit), `--repo` or `include` names a repo that is not in the fleet, the state database is locked by another run, or the clock went backwards. |
| 3 | `muster run` wrote the brief, but it is incomplete: a collector failed for the whole fleet, or nothing could be read at all. Treat the brief as unknown, not as clean. |

If a run dies after recording but before its brief is written, nothing is
lost: the next `muster run` reports against the last run that did produce a
brief, and `muster report` rebuilds the missing one.

## The agent

The triage stage is a [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview)
session. Its job is to turn a couple of hundred raw findings into about seven
items: group the same problem across repos, read the files and CI output
behind a finding before explaining it, and say what can wait. It does not write
the `Prompt: ...` issues; templates do.

It authenticates with `ANTHROPIC_API_KEY` if one is set, otherwise with a
logged-in Claude Code CLI. The first full run, over 45 repos, cost $0.35 on
Sonnet. Three things keep the bill down:

- A full run uses the agent only when there is news: something at or above
  `agent_min_severity` (default medium) that is new, back, or worse since its
  last brief. On other nights that brief is carried forward, dated, without
  the items whose findings have closed, and the night costs nothing. More
  advisories against a package it already covered are not news.
- It runs anyway once its last brief is `agent_refresh_days` old (default 7).
  `muster run --agent` runs it now.
- Each run is capped by `run_budget_usd`, and none starts that could take the
  month past `monthly_budget_usd`. Every run's cost goes into a ledger, and
  the brief shows the month to date.

If the agent fails for any reason, you still get the
deterministic brief, with a note saying why.

## Trust

Everything `muster` reads from a repo is treated as hostile: pull request
titles, CI logs, README text, file names and contents, branch names. Assume
whoever wrote them is trying to steer the agent.

- GitHub access goes through one wrapper that only issues `GET` requests and
  refuses any path outside the configured owner's repos, in any encoding.
  File paths are percent-encoded segment by segment. This was checked against
  the live API, but how GitHub resolves a path is GitHub's to change, so give
  the token read-only permissions and nothing more.
- OSV is sent package name, ecosystem, and version. Nothing else.
- The agent has no shell, no file access, no web access, and no write tools.
  It gets six read-only tools scoped to the fleet and returns a
  schema-validated brief. It runs in an empty directory with none of your
  Claude Code settings, skills, or MCP servers loaded. That is configured
  through the Agent SDK and relies on the SDK enforcing it. A successful
  prompt injection can make the brief wrong, and can make the agent read any
  file in the fleet, private repos included, and repeat it in the brief. It
  cannot reach an issue, and it cannot make anything happen. The brief always shows the
  raw finding list beside the agent's analysis.
- Filing issues is a separate command, and the only one that writes.
  `muster file` prints what it would create and a digest; `muster file --yes
  --plan DIGEST` creates that plan and refuses if it has changed. The text comes
  from templates that take only names, versions, paths, and ids from GitHub and
  OSV, never prose. It is then sanitized so that, as far as GitHub's renderer behaves as expected, it
  cannot mention anyone, load an image, link outside your own repos and a
  short allowlist, leave a reference on someone else's issue, or hide text in
  a comment or a collapsed block. An issue for a public repo that names one
  of your private repos is blocked unless you pass
  `--allow-private-mentions`. That check knows names, not content: read the
  dry run before you file.
- The brief links only to github.com, osv.dev, and docs.github.com. Lines
  printed to the terminal are single lines that GitHub Actions cannot read as
  workflow commands.
- Config, state, and briefs name your repos, including private ones. They are
  git-ignored here. If you automate this, keep it in a private repo.

## Run it nightly

`examples/nightly.yml` is a GitHub Actions workflow to copy into a private
repo beside your `muster.yaml`. It is not a workflow of this repo on purpose:
the job summary and artifact name every repo you own.
[examples/README.md](examples/README.md) is the runbook: the repo, the lock
file, a read-only token, the API key, the first run, what each failure looks
like, and how to recover.

With no pacing, a run over 56 repos made about 350 GitHub requests in half a
minute, so the job should cost a few Actions minutes a night plus the agent,
which was $0.35 on its first full run. Spacing requests out makes the job sleep
through Actions minutes that a private repo pays for, so the example turns it off.

The job fails, instead of quietly starting over, if the history is not
restored from the cache, and it fails on exit code 3 after publishing the
brief. Or run `muster run` from cron on any machine with `gh` and a Claude
Code login.

## Design

[docs/DESIGN.md](docs/DESIGN.md) has the data contract, the rule for when a
finding counts as resolved, and what each stage may and may not do.

## License

MIT
