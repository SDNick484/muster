from __future__ import annotations

from datetime import UTC, datetime

from muster.collectors import Context, actions
from muster.config import Config
from muster.gh import GHError
from muster.models import Repo
from muster.testing import FakeGH

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
SHA = "0123456789abcdef0123456789abcdef01234567"
WF = ".github/workflows"

HARDENED = f"""\
name: CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@{SHA} # v5.1.0
      - uses: ./.github/actions/local
      - uses: docker://ghcr.io/example/tool@sha256:{"ab" * 32}
      - run: uv run ruff check .
      - run: uv run pytest
        env:
          TOKEN: ${{{{ secrets.API_TOKEN }}}}
"""

UNPINNED = """\
name: Release
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: github/codeql-action/init@v3
      - uses: astral-sh/setup-uv@v5
      - uses: docker://alpine:3.20
      - uses: octo/own-action@v1
  call:
    permissions: {}
    uses: someone/shared/.github/workflows/build.yml@main
"""

NO_PERMISSIONS = """\
name: Lint
on: [push]
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo lint
"""

JOB_PERMISSIONS_ONLY = """\
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: echo a
"""

PR_TARGET_BAD = """\
name: Label
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: make test
"""

PR_TARGET_SAFE = """\
on: pull_request_target
permissions:
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo base branch only
"""

PR_HEAD_ON_PULL_REQUEST = """\
on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.head_ref }}
"""

SECRET_IN_RUN = """\
on: push
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: |
          curl -H "Authorization: Bearer ${{ secrets.DEPLOY_TOKEN }}" https://example.com/hook
      - run: echo "${{ secrets.OTHER }}" | docker login -u bot --password-stdin
"""

INJECTION = """\
on:
  issues:
    types: [opened]
  issue_comment:
permissions:
  issues: write
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "New issue ${{ github.event.issue.title }}"
      - uses: actions/github-script@v7
        with:
          script: |
            console.log("${{ github.event.comment.body }}")
"""

SAFE_EVENT_USE = """\
on: issues
permissions:
  issues: write
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "$TITLE from ${{ github.event.issue.number }} by ${{ github.actor }}"
        env:
          TITLE: ${{ github.event.issue.title }}
"""

BROKEN = "name: CI\non: push\njobs:\n  a:\n   steps: [\n  - oops: : :\n"


def make_ctx(files=None, routes=None, repos=("widget",), thresholds=None):
    gh = FakeGH(owner="octo", routes=routes, files=files)
    config = Config(owner="octo", workers=2, thresholds=thresholds or {})
    return Context(gh=gh, config=config, repos=[Repo(name=n) for n in repos], now=NOW)


def run(files=None, **kwargs):
    ctx = make_ctx(files=files, **kwargs)
    return actions.collect(ctx), ctx


def by_key(findings):
    return {f.key: f for f in findings}


def test_name_matches_registry():
    assert actions.NAME == "actions"


def test_hardened_workflow_is_clean():
    findings, ctx = run({("widget", f"{WF}/ci.yml"): HARDENED})
    assert findings == []
    assert ctx.errors == []


def test_repo_without_workflows_is_clean():
    findings, ctx = run({("widget", "README.md"): "# widget\n"})
    assert findings == []
    assert ctx.errors == []


def test_non_yaml_files_in_workflow_dir_are_ignored():
    findings, ctx = run(
        {("widget", f"{WF}/README.md"): "notes", ("widget", f"{WF}/x.txt"): "uses: a/b@v1"}
    )
    assert findings == []
    assert not [c for c in ctx.gh.calls if c[0] == "file" and c[1].endswith("x.txt")]


# -- pinning -----------------------------------------------------------------


def test_is_pinned():
    trusted = {"actions", "github", "octo"}
    assert actions.is_pinned("actions/checkout@v4", trusted)
    assert actions.is_pinned("github/codeql-action/analyze@v3", trusted)
    assert actions.is_pinned("Octo/own@main", trusted)
    assert actions.is_pinned(f"astral-sh/setup-uv@{SHA}", trusted)
    assert actions.is_pinned("./.github/actions/x", trusted)
    assert actions.is_pinned("docker://alpine@sha256:" + "0" * 64, trusted)
    assert not actions.is_pinned("astral-sh/setup-uv@v5", trusted)
    assert not actions.is_pinned(f"astral-sh/setup-uv@{SHA[:12]}", trusted)
    assert not actions.is_pinned("docker://alpine:3.20", trusted)
    assert not actions.is_pinned("someone/thing", trusted)


def test_unpinned_actions_roll_up_to_one_finding_per_repo():
    findings, _ = run(
        {
            ("widget", f"{WF}/release.yml"): UNPINNED,
            ("widget", f"{WF}/again.yaml"): UNPINNED,
            ("widget", f"{WF}/ci.yml"): HARDENED,
        }
    )
    assert [f.key for f in findings] == ["unpinned-actions"]
    finding = findings[0]
    assert finding.severity == "medium"
    assert finding.id == "actions:widget:unpinned-actions"
    assert finding.evidence["actions"] == [
        {"uses": "astral-sh/setup-uv@v5", "workflows": ["again.yaml", "release.yml"]},
        {"uses": "docker://alpine:3.20", "workflows": ["again.yaml", "release.yml"]},
        {
            "uses": "someone/shared/.github/workflows/build.yml@main",
            "workflows": ["again.yaml", "release.yml"],
        },
    ]
    assert finding.title.startswith("3 third-party actions")
    assert finding.url == "https://github.com/octo/widget/tree/main/.github/workflows"


def test_trusted_owners_threshold():
    files = {("widget", f"{WF}/release.yml"): UNPINNED}
    findings, _ = run(
        files, thresholds={"actions_trusted_owners": ["actions", "github", "astral-sh"]}
    )
    used = [a["uses"] for a in findings[0].evidence["actions"]]
    assert "astral-sh/setup-uv@v5" not in used
    findings, _ = run(files, thresholds={"actions_trusted_owners": []})
    used = [a["uses"] for a in findings[0].evidence["actions"]]
    assert "actions/checkout@v4" in used
    assert "octo/own-action@v1" not in used  # the fleet owner is always trusted


def test_unpinned_key_is_stable_when_versions_change():
    first, _ = run({("widget", f"{WF}/release.yml"): UNPINNED})
    second, _ = run({("widget", f"{WF}/release.yml"): UNPINNED.replace("@v5", "@v6")})
    assert [f.id for f in first] == [f.id for f in second]
    assert first[0].evidence != second[0].evidence


# -- permissions -------------------------------------------------------------


def test_missing_permissions_is_one_finding_listing_workflows():
    findings, _ = run(
        {
            ("widget", f"{WF}/lint.yml"): NO_PERMISSIONS,
            ("widget", f"{WF}/docs.yml"): NO_PERMISSIONS,
            ("widget", f"{WF}/ci.yml"): HARDENED,
            ("widget", f"{WF}/jobs.yml"): JOB_PERMISSIONS_ONLY,
        }
    )
    assert [f.key for f in findings] == ["missing-permissions"]
    assert findings[0].severity == "low"
    assert findings[0].evidence == {"workflows": ["docs.yml", "lint.yml"]}


def test_on_parsed_as_boolean_true_is_handled():
    # PyYAML turns the bare key `on` into True.
    import yaml

    doc = yaml.safe_load(PR_TARGET_BAD)
    assert True in doc and "on" not in doc
    assert actions._triggers(doc) == {"pull_request_target"}
    assert actions._triggers(yaml.safe_load(NO_PERMISSIONS)) == {"push"}
    assert actions._triggers(yaml.safe_load(PR_TARGET_SAFE)) == {"pull_request_target"}
    assert actions._triggers(yaml.safe_load('"on":\n  push:\njobs: {}\n')) == {"push"}


# -- pull_request_target -----------------------------------------------------


def test_pull_request_target_with_pr_head_checkout_is_high():
    findings, _ = run({("widget", f"{WF}/label.yml"): PR_TARGET_BAD})
    assert [f.key for f in findings] == ["pr-target-checkout/label.yml"]
    finding = findings[0]
    assert finding.severity == "high"
    assert finding.evidence["checkout_refs"] == ["${{ github.event.pull_request.head.sha }}"]
    assert finding.url == "https://github.com/octo/widget/blob/main/.github/workflows/label.yml"


def test_pull_request_target_without_head_checkout_is_fine():
    findings, _ = run({("widget", f"{WF}/label.yml"): PR_TARGET_SAFE})
    assert findings == []


def test_head_checkout_on_plain_pull_request_is_fine():
    findings, _ = run({("widget", f"{WF}/ci.yml"): PR_HEAD_ON_PULL_REQUEST})
    assert findings == []


def test_pr_target_is_one_finding_per_workflow():
    findings, _ = run(
        {
            ("widget", f"{WF}/a.yml"): PR_TARGET_BAD,
            ("widget", f"{WF}/b.yml"): PR_TARGET_BAD.replace(
                "github.event.pull_request.head.sha", "github.head_ref"
            ),
        }
    )
    assert sorted(f.key for f in findings) == [
        "pr-target-checkout/a.yml",
        "pr-target-checkout/b.yml",
    ]


# -- secrets and injection ---------------------------------------------------


def test_secret_interpolated_in_run_is_medium():
    findings, _ = run({("widget", f"{WF}/deploy.yml"): SECRET_IN_RUN})
    assert [f.key for f in findings] == ["secrets-in-run/deploy.yml"]
    assert findings[0].severity == "medium"
    assert findings[0].evidence["secrets"] == ["DEPLOY_TOKEN", "OTHER"]


def test_secret_passed_through_env_is_fine():
    findings, _ = run({("widget", f"{WF}/ci.yml"): HARDENED})
    assert not [f for f in findings if f.key.startswith("secrets-in-run")]


def test_untrusted_event_text_in_run_is_high():
    findings, _ = run({("widget", f"{WF}/greet.yml"): INJECTION})
    assert [f.key for f in findings] == ["script-injection/greet.yml"]
    assert findings[0].severity == "high"
    assert findings[0].evidence["fields"] == [
        "github.event.comment.body",
        "github.event.issue.title",
    ]


def test_event_text_through_env_and_safe_fields_are_fine():
    findings, _ = run({("widget", f"{WF}/greet.yml"): SAFE_EVENT_USE})
    assert findings == []


# -- unparseable -------------------------------------------------------------


def test_unparseable_workflow_is_one_low_finding_not_a_crash():
    findings, ctx = run(
        {
            ("widget", f"{WF}/broken.yml"): BROKEN,
            ("widget", f"{WF}/list.yml"): "- just\n- a list\n",
            ("widget", f"{WF}/empty.yml"): "",
            ("widget", f"{WF}/lint.yml"): NO_PERMISSIONS,
        }
    )
    keys = by_key(findings)
    assert set(keys) == {
        "unparseable/broken.yml",
        "unparseable/list.yml",
        "unparseable/empty.yml",
        "missing-permissions",
    }
    assert keys["unparseable/broken.yml"].severity == "low"
    assert ctx.errors == []


def test_odd_shapes_do_not_crash():
    weird = "on: push\npermissions: read-all\njobs:\n  a: nope\n  b:\n    steps: [1, two, {uses: 5}, {run: [x]}]\n  c:\n    steps: nope\n"
    findings, ctx = run({("widget", f"{WF}/weird.yml"): weird})
    assert findings == []
    assert ctx.errors == []


# -- claim check -------------------------------------------------------------

README_CLAIMS = """\
# widget

CI runs `ruff`, `mypy`, and `pytest` on every push.

- Dependencies are audited with pip-audit in GitHub Actions.
"""


def test_claim_without_matching_workflow_is_low():
    findings, _ = run(
        {
            ("widget", f"{WF}/ci.yml"): HARDENED,  # runs ruff and pytest only
            ("widget", "README.md"): README_CLAIMS,
        }
    )
    keys = by_key(findings)
    assert set(keys) == {"claim/mypy", "claim/pip-audit"}
    mypy = keys["claim/mypy"]
    assert mypy.severity == "low"
    assert mypy.evidence["readme_line"] == "CI runs `ruff`, `mypy`, and `pytest` on every push."
    assert mypy.evidence["readme_line_number"] == 3
    assert mypy.evidence["workflows"] == ["ci.yml"]
    assert "pip-audit in GitHub Actions" in keys["claim/pip-audit"].evidence["readme_line"]
    assert mypy.url == "https://github.com/octo/widget/blob/main/README.md"


def test_claim_key_does_not_move_with_the_readme_line():
    files = {("widget", f"{WF}/ci.yml"): HARDENED, ("widget", "README.md"): README_CLAIMS}
    first, _ = run(files)
    files[("widget", "README.md")] = "intro\n\nmore\n\n" + README_CLAIMS
    second, _ = run(files)
    assert sorted(f.id for f in first) == sorted(f.id for f in second)


def test_readme_telling_developers_to_run_tools_locally_is_not_a_claim():
    readme = """\
# widget

## Development

Run pytest locally before you push. Use `ruff check .` and `mypy` too.

My usual workflow is to run pytest locally in a venv.

```
pytest  # same as CI
```

CI does not run mypy yet.

## Roadmap

- pip-audit
"""
    findings, _ = run(
        {("widget", f"{WF}/lint.yml"): JOB_PERMISSIONS_ONLY, ("widget", "README.md"): readme}
    )
    assert findings == []
    assert actions.find_claims(readme, list(actions.DEFAULT_CLAIM_TOOLS)) == {}


def test_list_items_under_a_ci_heading_are_claims():
    readme = "# widget\n\n## Continuous integration\n\nEvery change gets:\n\n- ruff\n- pytest\n\n## Other\n\n- mypy\n"
    claims = actions.find_claims(readme, list(actions.DEFAULT_CLAIM_TOOLS))
    assert set(claims) == {"ruff", "pytest"}
    assert claims["ruff"] == (7, "- ruff")


def test_claim_satisfied_when_workflow_mentions_tool():
    workflow = HARDENED.replace("uv run pytest", "uv run mypy && uvx pip-audit && uv run pytest")
    findings, _ = run(
        {("widget", f"{WF}/ci.yml"): workflow, ("widget", "README.md"): README_CLAIMS}
    )
    assert findings == []


def test_tool_named_only_in_a_workflow_comment_does_not_satisfy_claim():
    workflow = HARDENED + "      # mypy is disabled for now\n"
    findings, _ = run(
        {("widget", f"{WF}/ci.yml"): workflow, ("widget", "README.md"): README_CLAIMS}
    )
    assert "claim/mypy" in by_key(findings)


def test_claim_satisfied_through_makefile_the_workflow_calls():
    workflow = HARDENED.replace("uv run pytest", "make check")
    files = {
        ("widget", f"{WF}/ci.yml"): workflow,
        ("widget", "README.md"): README_CLAIMS,
        ("widget", "Makefile"): "check:\n\tmypy src\n\tpytest\n\tpip-audit\n",
    }
    findings, ctx = run(files)
    assert findings == []
    assert ("file", "widget:Makefile", None) in ctx.gh.calls
    del files[("widget", "Makefile")]
    findings, _ = run(files)
    assert set(by_key(findings)) == {"claim/mypy", "claim/pip-audit", "claim/pytest"}


def test_claim_satisfied_through_repo_script():
    workflow = HARDENED.replace("uv run pytest", "bash scripts/ci.sh")
    findings, _ = run(
        {
            ("widget", f"{WF}/ci.yml"): workflow,
            ("widget", "README.md"): README_CLAIMS,
            ("widget", "scripts/ci.sh"): "mypy . && pytest && pip-audit\n",
        }
    )
    assert findings == []


def test_claim_check_skipped_when_an_external_reusable_workflow_is_called():
    findings, _ = run(
        {("widget", f"{WF}/release.yml"): UNPINNED, ("widget", "README.md"): README_CLAIMS}
    )
    assert [f.key for f in findings] == ["unpinned-actions"]


def test_claim_with_no_workflows_at_all():
    findings, _ = run({("widget", "README.md"): "Tests run with pytest in CI.\n"})
    assert [f.key for f in findings] == ["claim/pytest"]
    assert "no workflows" in findings[0].title


def test_claim_tools_threshold():
    files = {("widget", f"{WF}/ci.yml"): HARDENED, ("widget", "README.md"): README_CLAIMS}
    findings, _ = run(files, thresholds={"actions_claim_tools": ["mypy"]})
    assert [f.key for f in findings] == ["claim/mypy"]
    findings, ctx = run(files, thresholds={"actions_claim_tools": []})
    assert findings == []
    assert ("file", "widget:README.md", None) not in ctx.gh.calls


# -- fleet behavior ----------------------------------------------------------


class FailingLs(FakeGH):
    def ls(self, repo, path="", ref=None):
        if repo == "gadget":
            raise GHError("Server Error", 500)
        return super().ls(repo, path, ref)


def test_one_repo_failing_reports_an_error_and_keeps_the_other():
    gh = FailingLs(owner="octo", files={("widget", f"{WF}/lint.yml"): NO_PERMISSIONS})
    ctx = Context(
        gh=gh,
        config=Config(owner="octo", workers=2),
        repos=[Repo(name="gadget"), Repo(name="widget")],
        now=NOW,
    )
    findings = actions.collect(ctx)
    assert [f.id for f in findings] == ["actions:widget:missing-permissions"]
    assert [(e.collector, e.repo) for e in ctx.errors] == [("actions", "gadget")]
    assert "Server Error" in ctx.errors[0].message


def test_findings_are_per_repo_and_use_the_default_branch_in_urls():
    gh = FakeGH(
        owner="octo",
        files={
            ("widget", f"{WF}/lint.yml"): NO_PERMISSIONS,
            ("gadget", f"{WF}/deploy.yml"): SECRET_IN_RUN,
        },
    )
    ctx = Context(
        gh=gh,
        config=Config(owner="octo", workers=4),
        repos=[Repo(name="gadget", default_branch="trunk"), Repo(name="widget")],
        now=NOW,
    )
    findings = actions.collect(ctx)
    assert sorted(f.id for f in findings) == [
        "actions:gadget:secrets-in-run/deploy.yml",
        "actions:widget:missing-permissions",
    ]
    gadget = next(f for f in findings if f.repo == "gadget")
    assert "/blob/trunk/" in gadget.url


def test_call_budget_for_a_typical_repo():
    _, ctx = run({("widget", f"{WF}/ci.yml"): HARDENED, ("widget", "README.md"): README_CLAIMS})
    assert len(ctx.gh.calls) <= 10
