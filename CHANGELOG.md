# Changelog

## Unreleased

- `muster file` writes the `Prompt: ...` issues itself, from templates, one per
  repo and kind of fix. It takes a pattern and `--min-severity` (default
  medium), leaves out accepted findings, and does not file an issue again while
  one for the same work is open. It costs nothing.
- `muster file` skips work that is already on the default branch or that an open
  pull request already does, and notes pull requests that change the same files.
- The agent no longer drafts issues, and the brief lists what is ready to file
  instead of printing each draft. `brief.json` loses `proposed_issues`.
- A repo with issues turned off no longer stops `muster file` for the others.

## 0.1.0 (2026-12-23)

First release.

- Six read-only collectors: `ci`, `backlog`, `deps`, `vulns`, `actions`, and
  `settings`.
- SQLite history that tells new, still open, resolved, unread, and departed
  findings apart.
- A budget-capped triage agent with six read-only tools, and a complete brief
  without it (`--no-agent`).
- Markdown and self-contained HTML briefs.
- `muster file`, which creates the drafted issues only from a plan you have seen.
- The agent runs only when something at or above `agent_min_severity` is new,
  back, or worse since its last brief, or when that brief is
  `agent_refresh_days` old. On other nights that brief is carried forward at
  no cost. `muster run --agent` runs it anyway.
- `run_budget_usd` caps each agent run, and none starts that could take the
  month past `monthly_budget_usd`.
- `accept:` rules in the config to live with a finding for good, or until a
  date. The brief says how many each rule holds back.
- `muster list`, which prints finding ids for those rules.
- Request pacing, and a reserve of GitHub requests left for other work.
- A nightly GitHub Actions example with a hashed lock file and a runbook.
