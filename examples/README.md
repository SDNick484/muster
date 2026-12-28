# Run muster every night

This sets up `nightly.yml` in a private repo, called `OWNER/ops` here. The
repo has to be private: the job summary, the log, and the artifact name every
repo you own.

What a night costs: a few Actions minutes, and whatever the agent uses,
capped at `run_budget_usd`. `muster spend` and the foot of each brief show the
total for the month.

## Set it up

1. Create the repo and copy the files, from a checkout of muster at the ref
   you are going to install:

   ```sh
   gh repo create OWNER/ops --private --clone
   mkdir -p ops/.github/workflows
   cp muster/examples/nightly.yml ops/.github/workflows/nightly.yml
   cp muster/examples/requirements.txt ops/requirements.txt
   cp muster/config.example.yaml ops/muster.yaml
   vim ops/muster.yaml        # set owner:
   ```

   Commit and push. The schedule starts now, and each night fails at the
   "Require the history" step until step 5 is done.

2. Create a fine-grained token at <https://github.com/settings/personal-access-tokens/new>.
   Resource owner: you. Repository access: all repositories. Permissions, all
   read-only: Actions, Administration, Contents, Dependabot alerts, Issues,
   Metadata, Pull requests, and Secret scanning alerts. The header of
   `nightly.yml` says what each one feeds. Note its expiry date: an expired
   token makes the run exit 2.

3. Create an API key at <https://platform.claude.com/settings/keys>. A spend
   limit on its workspace is a second cap that muster does not control.

4. Store both, and say what to install. Each `gh secret set` prompts for the
   value, so it stays out of your shell history:

   ```sh
   gh secret set MUSTER_GH_TOKEN --repo OWNER/ops
   gh secret set ANTHROPIC_API_KEY --repo OWNER/ops
   gh variable set MUSTER_SOURCE --repo OWNER/ops --body "git+https://github.com/OWNER/muster@v0.1.0"
   ```

   A full commit SHA in place of `v0.1.0` cannot be moved later. `MUSTER_PACE`
   is optional; leave it unset for no spacing.

5. First run, with a new history and no model:

   ```sh
   gh workflow run nightly.yml --repo OWNER/ops -f bootstrap=true -f no_agent=true
   ```

   Read the job summary. "Could not check" should be empty, or explained by a
   permission you chose not to give.

6. Second run, with the agent. This proves the history came back:

   ```sh
   gh workflow run nightly.yml --repo OWNER/ops
   ```

   The brief should not say it is the first recorded run, and its Spend
   section should name the model.

To keep an existing local history instead of starting a new one, there is no
upload path into the Actions cache; the first-seen dates start over.

## What you see

| Result | Meaning | Do |
|---|---|---|
| Green | The brief is in the job summary, and the artifact has the HTML. | Read it. |
| Green, and the brief says the agent was not used | The key is missing or refused, or a cap was hit. The note says which. The findings are complete. | Fix the key, or raise the cap. |
| Red at "Require the history" | The cache had no `state.db`. | See below. |
| Red at "Install" | `MUSTER_SOURCE` is unset or not pinned, or a file did not match its hash. | Read the error. Do not work around a hash mismatch: find out why. |
| Red at "Roll call", exit 2 | Nothing was recorded: bad config, a bad `MUSTER_PACE`, or a token that is expired or cannot list the repos. | Fix it and run again. |
| Red at "Fail when the brief is incomplete", exit 3 | The brief was published, but a collector could not check the fleet. | Read "Could not check". Treat the brief as unknown, not as clean. |

## File issues from a nightly run

The job never files anything. Fetch the run's artifact to a machine where `gh`
can create issues, read the plan, and file it from there:

```sh
gh run list --repo OWNER/ops --workflow nightly.yml --limit 1
gh run download RUN_ID --repo OWNER/ops --name brief-RUN_ID --dir nightly
MUSTER_STATE_DIR=nightly muster file
MUSTER_STATE_DIR=nightly muster file --yes --plan DIGEST
```

Add a pattern such as `'vulns:*'`, or `--min-severity low`, to choose what to
file. The dry run prints the exact command to repeat.

## Recover from a lost history

GitHub evicts a cache nobody has read for 7 days, so this follows a week of
failed or disabled runs. Look for one first:

```sh
gh cache list --repo OWNER/ops --key muster-state-
```

If there is one, run the workflow again. If not, start over with
`-f bootstrap=true`. First-seen dates and the month's spend so far are lost;
the findings are not.

## Upgrade

Read the changelog, then copy `requirements.txt` and `nightly.yml` again from
the new ref and set `MUSTER_SOURCE` to it, together. muster scans
`requirements.txt` like any other in the fleet, so an advisory against one of
its own dependencies shows up in the brief.
