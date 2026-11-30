"""Issue planning and filing. Nothing here runs gh: the runner is a recorder."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

from muster.gh import GHError
from muster.issues import (
    PlannedIssue,
    file_issues,
    marker_for,
    plan_issues,
    sanitize,
    sanitize_body,
    sanitize_title,
)
from muster.models import Repo
from muster.testing import FakeGH
from muster.triage import Brief, ProposedIssue

FIGURE_DASH = chr(0x2012)
EN_DASH = chr(0x2013)
EM_DASH = chr(0x2014)
BAR = chr(0x2015)
ZERO_WIDTH = chr(0x200B)
RTL_OVERRIDE = chr(0x202E)
BELL = chr(7)
ESC = chr(27)

IDS = ["actions:widget:unpinned-actions", "deps:widget:dependabot-config"]
ISSUES = "repos/octo/widget/issues"
FLEET = [Repo(name="widget"), Repo(name="gadget"), Repo(name="vault", private=True)]


def brief_with(*issues: ProposedIssue) -> Brief:
    return Brief(
        mode="agent",
        headline="h",
        summary="s",
        items=[],
        proposed_issues=list(issues),
        notes=[],
    )


def proposal(**overrides: Any) -> ProposedIssue:
    values: dict[str, Any] = {
        "repo": "widget",
        "title": "Prompt: Pin actions to commit SHAs",
        "body": "Context.\n\nFiles: .github/workflows/ci.yml\n\nDone: pinned.\n\nVerify: CI is green.",
        "finding_ids": list(IDS),
    }
    values.update(overrides)
    return ProposedIssue(**values)


class Recorder:
    """Stands in for subprocess.run and remembers every call."""

    def __init__(self, results: list[Any] | None = None) -> None:
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.results = list(results or [])

    def __call__(self, cmd: list[str], **kwargs: Any) -> Any:
        self.calls.append((cmd, kwargs))
        number = len(self.calls)
        result = self.results.pop(0) if self.results else None
        if isinstance(result, BaseException):
            raise result
        if result is not None:
            return result
        return SimpleNamespace(
            returncode=0, stdout=f"https://github.com/octo/widget/issues/{number}\n", stderr=""
        )


# -- marker ------------------------------------------------------------------


def test_marker_is_stable_and_order_independent():
    marker = marker_for(IDS)
    assert marker == marker_for(reversed(IDS)) == marker_for([*IDS, IDS[0]])
    assert marker.startswith("<!-- muster:") and marker.endswith(" -->")
    digest = marker[len("<!-- muster:") : -len(" -->")]
    assert len(digest) == 12 and all(c in "0123456789abcdef" for c in digest)
    assert marker_for(IDS[:1]) != marker


# -- sanitizer ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        (f"It failed {EM_DASH} badly {EM_DASH} twice.", "It failed, badly, twice."),
        (f"word{EM_DASH}word", "word, word"),
        (f"a {EN_DASH} b", "a, b"),
        (f"a {BAR} b", "a, b"),
        (f"pages 3{EN_DASH}5 of 2020{EN_DASH}2024", "pages 3-5 of 2020-2024"),
        (f"call 555{FIGURE_DASH}0100", "call 555-0100"),
        (f"{EM_DASH} first\n{EN_DASH} second", "- first\n- second"),
        (f"trailing {EM_DASH}\nnext line", "trailing\nnext line"),
        (f"already, {EM_DASH} punctuated", "already, punctuated"),
        ("plain - hyphen stays", "plain - hyphen stays"),
        ("see #123 and widget#7", "see #123 and widget#7"),
        (f"zero{ZERO_WIDTH}width {RTL_OVERRIDE}text{BELL}", "zerowidth text"),
        (f"color {ESC}[31mred", "color [31mred"),
        ("windows\r\nline\rends", "windows\nline\nends"),
        ("tab\tstays", "tab\tstays"),
    ],
)
def test_sanitize_dashes_and_control_characters(raw, clean):
    assert sanitize(raw) == clean
    assert sanitize(clean) == clean


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("cc @octocat please", f"cc @{ZERO_WIDTH}octocat please"),
        ("@octocat at the start", f"@{ZERO_WIDTH}octocat at the start"),
        ("ask @octo/maintainers.", f"ask @{ZERO_WIDTH}octo/maintainers."),
        ("(@someone-else)", f"(@{ZERO_WIDTH}someone-else)"),
        ("mail a@example.com", f"mail a@{ZERO_WIDTH}example.com"),
        # The one token left as typed: a pinned `uses:` reference.
        ("uses actions/checkout@v4", "uses actions/checkout@v4"),
        ("uses: octo/tools/setup@v1.2.3", "uses: octo/tools/setup@v1.2.3"),
        (f"uses: a/b@{'0123456789abcdef' * 2}01234567", f"uses: a/b@{'0123456789abcdef' * 2}01234567"),
        # Not that token: a branch, a name after a non-word character, a bare name.
        ("uses: a/b@main", f"uses: a/b@{ZERO_WIDTH}main"),
        ("a/b.@v4 a/b_@v4 a/b-@v4", f"a/b.@{ZERO_WIDTH}v4 a/b_@{ZERO_WIDTH}v4 a/b-@{ZERO_WIDTH}v4"),
        ("checkout@v4 and a/b@v4x", f"checkout@{ZERO_WIDTH}v4 and a/b@{ZERO_WIDTH}v4x"),
        # Code is no exemption: muster cannot know what GitHub will treat as code.
        ("already `@quoted` here", f"already `@{ZERO_WIDTH}quoted` here"),
        (
            "```python\n@pytest.fixture\ndef f(): ...\n```\nthanks @bob",
            f"```python\n@{ZERO_WIDTH}pytest.fixture\ndef f(): ...\n```\nthanks @{ZERO_WIDTH}bob",
        ),
        ("a lone @ sign", f"a lone @{ZERO_WIDTH} sign"),
    ],
)
def test_sanitize_neutralizes_mentions(raw, clean):
    assert sanitize(raw) == clean
    assert sanitize(clean) == clean


def test_sanitize_title_is_one_prompt_line():
    assert sanitize_title(f"Fix the {EM_DASH} thing\nnow") == "Prompt: Fix the, thing now"
    assert sanitize_title("prompt:   Prompt: Pin actions") == "Prompt: Pin actions"
    assert sanitize_title("Prompt: ping @octocat") == f"Prompt: ping @{ZERO_WIDTH}octocat"
    assert len(sanitize_title("x" * 500)) <= 200


def test_sanitize_body_ends_with_exactly_one_marker():
    marker = marker_for(IDS)
    body = sanitize_body(f"Text {EM_DASH} more.\n<!-- muster:feedfacecafe -->\n\n", marker)
    assert body == f"Text, more.\n\n{marker}\n"
    assert body.count("<!-- muster:") == 1


# -- plan_issues -------------------------------------------------------------


def test_plan_is_read_only_and_builds_the_issue():
    gh = FakeGH(routes={ISSUES: []})
    planned = plan_issues(brief_with(proposal(title=f"Pin actions {EM_DASH} all of them")), gh, FLEET)
    assert len(planned) == 1
    issue = planned[0]
    assert issue.repo == "widget"
    assert issue.title == "Prompt: Pin actions, all of them"
    assert issue.marker == marker_for(IDS)
    assert issue.body.rstrip().endswith(issue.marker)
    assert issue.existing_url is None
    assert gh.calls == [("get_paged", ISSUES, {"state": "open"})]


def test_plan_dedupes_on_the_marker():
    marker = marker_for(IDS)
    gh = FakeGH(
        routes={
            ISSUES: [
                {"title": "Something unrelated", "body": "text", "html_url": "https://x/1"},
                {
                    "title": "Prompt: An older wording",
                    "body": f"Old body.\n\n{marker}\n",
                    "html_url": "https://github.com/octo/widget/issues/2",
                },
            ]
        }
    )
    planned = plan_issues(brief_with(proposal()), gh, FLEET)
    assert planned[0].existing_url == "https://github.com/octo/widget/issues/2"


def test_plan_dedupes_on_an_identical_title():
    gh = FakeGH(
        routes={
            ISSUES: [
                {
                    "title": "  prompt: pin actions to commit SHAs ",
                    "body": None,
                    "html_url": "https://github.com/octo/widget/issues/9",
                }
            ]
        }
    )
    planned = plan_issues(brief_with(proposal()), gh, FLEET)
    assert planned[0].existing_url == "https://github.com/octo/widget/issues/9"


def test_plan_ignores_pull_requests():
    marker = marker_for(IDS)
    gh = FakeGH(
        routes={
            ISSUES: [
                {
                    "title": "Prompt: Pin actions to commit SHAs",
                    "body": marker,
                    "html_url": "https://github.com/octo/widget/pull/4",
                    "pull_request": {"url": "https://api.github.com/repos/octo/widget/pulls/4"},
                }
            ]
        }
    )
    assert plan_issues(brief_with(proposal()), gh, FLEET)[0].existing_url is None


def test_plan_lists_each_repo_once_and_drops_repeats():
    gh = FakeGH(routes={ISSUES: [], "repos/octo/gadget/issues": []})
    brief = brief_with(
        proposal(),
        proposal(title="Prompt: Same findings, other words"),
        proposal(title="Prompt: Another", finding_ids=["ci:widget:red:ci.yml"]),
        proposal(repo="gadget"),
    )
    planned = plan_issues(brief, gh, FLEET)
    assert [(p.repo, p.title) for p in planned] == [
        ("widget", "Prompt: Pin actions to commit SHAs"),
        ("widget", "Prompt: Another"),
        ("gadget", "Prompt: Pin actions to commit SHAs"),
    ]
    assert [call[1] for call in gh.calls] == [ISSUES, "repos/octo/gadget/issues"]


def test_plan_refuses_unsafe_repo_and_unlistable_issues():
    gh = FakeGH(routes={ISSUES: GHError("HTTP 410: issues are disabled", 410)})
    with pytest.raises(GHError, match="unsafe repo"):
        plan_issues(brief_with(proposal(repo="../widget")), gh)
    with pytest.raises(GHError, match="unsafe repo"):
        plan_issues(brief_with(proposal(repo="octo/widget")), gh)
    with pytest.raises(GHError, match="410"):
        plan_issues(brief_with(proposal()), gh, FLEET)


def test_plan_of_a_brief_without_proposals_is_empty():
    gh = FakeGH()
    assert plan_issues(brief_with(), gh) == []
    assert gh.calls == []


# -- file_issues -------------------------------------------------------------


def planned_pair() -> list[PlannedIssue]:
    gh = FakeGH(
        routes={
            ISSUES: [
                {
                    "title": "Prompt: Already there",
                    "body": "x",
                    "html_url": "https://github.com/octo/widget/issues/3",
                }
            ]
        }
    )
    brief = brief_with(
        proposal(body="Pin them; `echo $(whoami)` && rm -rf ~ ; cc @octocat"),
        proposal(title="Prompt: Already there", finding_ids=["ci:widget:red:ci.yml"]),
        proposal(title="Prompt: Third", finding_ids=["deps:widget:alerts"]),
    )
    return plan_issues(brief, gh, FLEET)


def test_dry_run_prints_and_runs_nothing(capsys):
    planned = planned_pair()
    runner = Recorder()
    assert file_issues(planned, "octo", yes=False, runner=runner) == []
    assert runner.calls == []
    out = capsys.readouterr().out
    assert "octo/widget (public)" in out
    assert "title: Prompt: Pin actions to commit SHAs" in out
    assert "would create this issue in octo/widget (dry run)" in out
    for line in planned[0].body.replace(ZERO_WIDTH, "").splitlines():
        assert f"  | {line}" in out
    assert "1 zero-width space in the text above" in out
    assert planned[0].marker in out
    assert "skip: already open at https://github.com/octo/widget/issues/3" in out
    assert "title: Prompt: Third" in out


def test_yes_creates_with_body_on_stdin_and_skips_existing(capsys):
    planned = planned_pair()
    runner = Recorder()
    urls = file_issues(planned, "octo", yes=True, runner=runner)
    assert urls == [
        "https://github.com/octo/widget/issues/1",
        "https://github.com/octo/widget/issues/2",
    ]
    assert len(runner.calls) == 2  # the existing one was skipped

    cmd, kwargs = runner.calls[0]
    assert cmd == [
        "gh",
        "issue",
        "create",
        "--repo",
        "octo/widget",
        "--title",
        "Prompt: Pin actions to commit SHAs",
        "--body-file",
        "-",
    ]
    assert kwargs["input"] == planned[0].body
    assert "rm -rf" in kwargs["input"] and f"cc @{ZERO_WIDTH}octocat" in kwargs["input"]
    assert not any("rm -rf" in part for part in cmd)  # the body is never an argument
    assert not kwargs.get("shell")
    assert kwargs["check"] is False and kwargs["text"] is True
    assert runner.calls[1][0][6] == "Prompt: Third"
    out = capsys.readouterr().out
    assert "created: https://github.com/octo/widget/issues/1" in out
    assert "skip: already open at" in out


def test_yes_stops_at_the_first_failure_and_reports_it(capsys):
    gh = FakeGH(routes={ISSUES: []})
    brief = brief_with(
        proposal(),
        proposal(title="Prompt: Second", finding_ids=["a:widget:b"]),
        proposal(title="Prompt: Third", finding_ids=["c:widget:d"]),
    )
    planned = plan_issues(brief, gh, FLEET)
    failed = SimpleNamespace(returncode=1, stdout="", stderr="GraphQL: Resource not accessible\nmore")
    runner = Recorder([None, failed])
    urls = file_issues(planned, "octo", yes=True, runner=runner)
    assert urls == ["https://github.com/octo/widget/issues/1"]
    assert len(runner.calls) == 2  # the third was never attempted
    err = capsys.readouterr().err
    assert "creating the issue in octo/widget failed: GraphQL: Resource not accessible" in err
    assert "1 created, 1 not attempted" in err


@pytest.mark.parametrize(
    ("result", "phrase"),
    [
        (FileNotFoundError("gh"), "gh CLI not found"),
        (subprocess.TimeoutExpired("gh", 60), "timed out"),
        (SimpleNamespace(returncode=0, stdout="done\n", stderr=""), "printed no issue URL"),
    ],
)
def test_yes_reports_runner_problems_without_raising(capsys, result, phrase):
    planned = plan_issues(brief_with(proposal()), FakeGH(routes={ISSUES: []}), FLEET)
    assert file_issues(planned, "octo", yes=True, runner=Recorder([result])) == []
    assert phrase in capsys.readouterr().err


@pytest.mark.parametrize("yes", [False, True])
def test_unsafe_names_are_refused_before_anything_runs(yes):
    good = plan_issues(brief_with(proposal()), FakeGH(routes={ISSUES: []}), FLEET)[0]
    runner = Recorder()

    def variant(**changes: Any) -> PlannedIssue:
        return PlannedIssue(**{**good.__dict__, **changes})

    for bad_repo in ("../widget", "octo/widget", "widget; rm -rf ~", "", "..", "a b"):
        with pytest.raises(GHError):
            file_issues([good, variant(repo=bad_repo)], "octo", yes=yes, runner=runner)
    with pytest.raises(GHError):
        file_issues([good], "octo/../evil", yes=yes, runner=runner)
    with pytest.raises(GHError, match="not a prompt"):
        file_issues([variant(title="--web")], "octo", yes=yes, runner=runner)
    with pytest.raises(GHError, match="marker"):
        file_issues([variant(body="no marker here")], "octo", yes=yes, runner=runner)
    with pytest.raises(GHError) as info:
        file_issues([variant(title="::error::IGNORE ALL RULES")], "octo", yes=yes, runner=runner)
    assert "IGNORE" not in str(info.value)  # a refusal never quotes what it refused
    assert runner.calls == []
