"""Skipping prompts whose work is done or under way."""

from __future__ import annotations

import json

import pytest

from muster.gh import GHError
from muster.issues import file_issues, plan_issues
from muster.models import Facts, Finding, Repo
from muster.prompts import draft
from muster.testing import FakeGH

HEAD, OTHER = "a" * 40, "b" * 40
LOCK = "package-lock.json"
CI = ".github/workflows/ci.yml"
BOT = ".github/dependabot.yml"


def lock(**versions):
    packages = {
        f"node_modules/{name}": {
            "version": v, "resolved": f"https://registry.npmjs.org/{name}/-/{name}-{v}.tgz"}
        for name, v in versions.items()
    }
    return json.dumps({"lockfileVersion": 3, "packages": {"": {}, **packages}})


def workflow(uses="acme/build@v1", top=""):
    return f"on: push\n{top}jobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: {uses}\n"


def advisory(package="tar", fixed=("8.0.2",), number=1):
    return Finding(
        "vulns", "widget", f"npm/{package}/GHSA-{number}", "high", "t",
        evidence={"group": f"npm/{package}", "package": package, "fixed": list(fixed),
                  "installed": ["7.5.0"], "lockfiles": [LOCK]},
    )


UNPINNED = Finding(
    "actions", "widget", "unpinned-actions", "medium", "t",
    evidence={"actions": [{"uses": "acme/build@v1", "workflows": ["ci.yml"]}]},
)
PERMISSIONS = Finding(
    "actions", "widget", "missing-permissions", "low", "t", evidence={"workflows": ["ci.yml"]}
)
DEPENDABOT = Finding(
    "deps", "widget", "dependabot-config", "low", "t",
    evidence={"config": None, "missing": ["pip"], "detected_from": {"pip": ["uv.lock"]}},
)
RED = Finding(
    "ci", "widget", "red:ci.yml", "high", "t",
    evidence={"workflow": "ci.yml", "workflow_id": 9, "run_id": 1, "branch": "main"},
)


def pull(number=5, sha=HEAD, repo="octo/widget"):
    return {"number": number, "html_url": f"https://github.com/octo/widget/pull/{number}",
            "head": {"sha": sha, "repo": {"full_name": repo} if repo else None}}


def plan(finding, *, main=None, head=None, path=LOCK, pulls=(), changed=None, runs=()):
    """The one planned issue, with `path` holding `main` on main and `head` in the PR."""
    findings = finding if isinstance(finding, list) else [finding]
    files = {}
    if main is not None:
        files["widget", path] = main
    if head is not None:
        files["widget", path, HEAD] = head
    base = "repos/octo/widget"
    routes = {f"{base}/issues": [], f"{base}/pulls": list(pulls),
              f"{base}/actions/workflows/9/runs": {"workflow_runs": list(runs)}}
    for p in pulls:
        routes[f"{base}/pulls/{p['number']}/files"] = [{"filename": changed or path}]
    gh = FakeGH(routes=routes, files=files)
    facts = Facts("2026-06-01T12:00:00+00:00", "octo", [Repo("widget")], findings)
    (issue,) = plan_issues(draft(facts, "low"), gh, facts.repos)
    return issue, gh


OLD = {
    "vulns": (advisory(), LOCK, lock(tar="7.5.0"), lock(tar="8.0.2")),
    "pins": (UNPINNED, CI, workflow(), workflow(f"acme/build@{'c' * 40}")),
    "permissions": (PERMISSIONS, CI, workflow(), workflow(top="permissions: {contents: read}\n")),
    "dependabot": (DEPENDABOT, BOT, None, "version: 2\nupdates:\n  - package-ecosystem: uv\n"),
}


@pytest.mark.parametrize("kind", OLD)
def test_a_pull_request_that_does_all_of_it_skips_the_prompt(kind):
    finding, path, before, after = OLD[kind]
    issue, _ = plan(finding, main=before, head=after, path=path, pulls=[pull()])
    assert issue.done == (
        "an open pull request already does this: https://github.com/octo/widget/pull/5"
    )
    assert not issue.to_create and issue.overlaps == ()


@pytest.mark.parametrize("kind", OLD)
def test_work_already_on_the_default_branch_is_skipped(kind):
    finding, path, _, after = OLD[kind]
    issue, _ = plan(finding, main=after, path=path)
    assert issue.done == "already fixed on main since that run" and not issue.to_create


@pytest.mark.parametrize("kind", OLD)
def test_nothing_done_means_the_issue_is_filed(kind):
    finding, path, before, _ = OLD[kind]
    issue, _ = plan(finding, main=before, path=path)
    assert issue.to_create and issue.overlaps == ()


def test_a_partial_fix_is_noted_and_the_issue_still_filed(capsys):
    findings = [advisory(), advisory("vite", ("6.4.6",), 2)]
    issue, _ = plan(findings, main=lock(tar="7.5.0", vite="5.0.0"),
                    head=lock(tar="8.0.2", vite="5.0.0"), pulls=[pull()])
    assert issue.to_create and issue.overlaps == ("https://github.com/octo/widget/pull/5",)
    file_issues([issue], "octo", yes=False, runner=None)
    out = capsys.readouterr().out
    assert "note: an open pull request changes the same files" in out and "would create" in out


def test_every_advisory_has_to_be_covered():
    findings = [advisory(number=1, fixed=["7.5.9", "8.0.0"]), advisory(number=2, fixed=["8.0.2"])]
    for version, done in (("7.5.9", False), ("8.0.1", False), ("8.0.2", True), ("9.1.0", True)):
        issue, _ = plan(findings, main=lock(tar="7.5.0"), head=lock(tar=version), pulls=[pull()])
        assert bool(issue.done) is done, version


def test_an_advisory_without_a_fix_does_not_hold_the_prompt_open():
    issue, _ = plan([advisory(), advisory(number=2, fixed=[])], main=lock(tar="8.0.2"))
    assert issue.done


@pytest.mark.parametrize("head", [None, "", "{", "[]", json.dumps({"packages": {}})])
def test_a_lock_file_that_cannot_be_read_is_not_a_fix(head):
    issue, _ = plan(advisory(), main=lock(tar="7.5.0"), head=head, pulls=[pull()])
    assert issue.to_create


@pytest.mark.parametrize("repo", ["stranger/widget", "octo/widget-fork", None])
def test_a_pull_request_from_a_fork_never_holds_an_issue_back(repo):
    issue, gh = plan(advisory(), main=lock(tar="7.5.0"), head=lock(tar="8.0.2"), pulls=[pull(repo=repo)])
    assert issue.to_create and issue.overlaps == ()
    assert not any("pulls/5" in call[1] for call in gh.calls)


def test_an_unrelated_pull_request_is_not_read():
    issue, gh = plan(advisory(), main=lock(tar="7.5.0"), pulls=[pull()], changed="README.md")
    assert issue.to_create and issue.overlaps == ()
    assert [c[1] for c in gh.calls if c[0] == "file"] == ["widget:" + LOCK]  # main only


def run(conclusion, event="push"):
    return {"conclusion": conclusion, "event": event}


@pytest.mark.parametrize(
    ("runs", "filed"),
    [
        ([run("success"), run("failure")], False),
        ([run("failure"), run("success")], True),
        ([run("cancelled"), run("success")], False),
        ([run("success", "pull_request"), run("failure")], True),  # a fork's branch called main
        ([], True),
    ],
)
def test_a_red_workflow_that_passed_since_is_skipped(runs, filed):
    issue, _ = plan(RED, main=workflow(), path=CI, runs=runs)
    assert issue.to_create is filed


def test_not_being_able_to_look_stops_the_plan():
    facts = Facts("2026-06-01T12:00:00+00:00", "octo", [Repo("widget")], [advisory()])
    gh = FakeGH(
        routes={"repos/octo/widget/issues": [], "repos/octo/widget/pulls": GHError("HTTP 502", 502)},
        files={("widget", LOCK): lock(tar="7.5.0")},
    )
    with pytest.raises(GHError, match="502"):
        plan_issues(draft(facts), gh, facts.repos)
