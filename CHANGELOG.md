# Changelog

## 0.1.0 (unreleased)

First release.

- Six read-only collectors: `ci`, `backlog`, `deps`, `vulns`, `actions`, and
  `settings`.
- SQLite history that tells new, still open, resolved, unread, and departed
  findings apart.
- A budget-capped triage agent with six read-only tools, and a complete brief
  without it (`--no-agent`).
- Markdown and self-contained HTML briefs.
- `muster file`, which creates the drafted issues only from a plan you have seen.
- Request pacing, and a reserve of GitHub requests left for other work.
- A nightly GitHub Actions example with a hashed lock file and a runbook.
