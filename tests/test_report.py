from __future__ import annotations

import re
from dataclasses import dataclass, field

import pytest

from muster.models import CollectorError, Facts, Finding, Repo
from muster.report import (
    BADGE_COLORS,
    PAGE_COLORS,
    md,
    render_html,
    render_markdown,
    safe_url,
)
from muster.state import Diff, SpendSummary

NOW = "2026-11-30T06:00:00+00:00"
EVIL = "<script>alert(1)</script> | @someone [x](javascript:alert(1))"


# Stand-ins with the field names DESIGN.md gives, so these tests do not
# depend on muster.triage.
@dataclass
class BriefItem:
    title: str
    severity: str
    finding_ids: list[str]
    analysis: str
    action: str


@dataclass
class ProposedIssue:
    repo: str
    title: str
    body: str
    finding_ids: list[str]


@dataclass
class Brief:
    mode: str = "agent"
    headline: str = "One thing needs you today"
    summary: str = "A short paragraph."
    items: list[BriefItem] = field(default_factory=list)
    proposed_issues: list[ProposedIssue] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    model: str | None = "claude-test"
    cost_usd: float | None = 0.37
    input_tokens: int = 1200
    output_tokens: int = 300
    turns: int = 4


def finding(collector="ci", repo="widget", key="red", severity="high", title=None, **kw) -> Finding:
    kw.setdefault("url", f"https://github.com/octo/{repo}/actions")
    title = title or f"{collector} {key} problem"
    return Finding(collector=collector, repo=repo, key=key, severity=severity, title=title, **kw)


def facts(findings=(), *, repos=None, errors=(), collectors=None) -> Facts:
    names = repos if repos is not None else sorted({f.repo for f in findings} | {"widget"})
    return Facts(
        generated_at=NOW,
        owner="octo",
        repos=[Repo(name=n) for n in names],
        findings=list(findings),
        errors=list(errors),
        collectors_run=list(
            collectors or ["ci", "backlog", "deps", "vulns", "actions", "settings"]
        ),
    )


def spend(**kw) -> SpendSummary:
    base = {
        "month": "2026-11",
        "month_to_date_usd": 4.12,
        "monthly_budget_usd": 100.0,
        "runs_this_month": 14,
        "last_run_usd": 0.37,
        "projected_month_usd": 4.12,
    }
    base.update(kw)
    return SpendSummary(**base)


def both(f: Facts, d: Diff, b: Brief | None = None, s: SpendSummary | None = None):
    b = b or Brief()
    s = s or spend()
    return render_markdown(f, d, b, s), render_html(f, d, b, s)


def fleet_wide(n=12, severity="medium"):
    return [
        finding("actions", f"widget-{i:02d}", "unpinned", severity, "Actions not pinned to a SHA")
        for i in range(1, n + 1)
    ]


# -- layout -------------------------------------------------------------------


def test_first_run_is_a_baseline_shown_once():
    found = [finding(repo=f"widget-{i:02d}", key=f"k{i}") for i in range(1, 9)]
    diff = Diff(new=found, first_seen={f.id: NOW for f in found}, baseline=True)
    markdown, page = both(facts(found), diff)
    for text in (markdown, page):
        assert "Baseline: open findings" in text
        assert "first recorded run" in text
        assert "New since last night" not in text
        assert "Still open" not in text
        assert "Resolved since last night" not in text
        assert "open (baseline)" in text
    for f in found:
        assert markdown.count(f"{f.key} problem") == 1
        assert page.count(f"{f.key} problem") == 1


def test_second_run_has_new_resolved_and_still_open_with_ages():
    old = finding(key="old", title="Old problem")
    new = finding(key="new", title="Fresh problem", detail="Broke last night.")
    gone = finding(key="gone", title="Fixed problem")
    diff = Diff(
        new=[new],
        persisting=[old],
        resolved=[gone],
        first_seen={
            old.id: "2026-11-09T06:00:00+00:00",
            new.id: NOW,
            gone.id: "2026-11-27T06:00:00+00:00",
        },
    )
    markdown, page = both(facts([old, new]), diff)
    for text in (markdown, page):
        assert "Baseline" not in text
        order = [
            text.index(heading)
            for heading in ("New since last night", "Resolved since last night", "Still open")
        ]
        assert order == sorted(order)
        assert "Broke last night." in text
    assert (
        "**1 new** \u00b7 **1 resolved** \u00b7 **1 still open** \u00b7 **0 could not check**"
        in markdown
    )
    assert "widget \u00b7 ci \u00b7 21d" in markdown
    assert "widget \u00b7 ci \u00b7 new" in markdown
    assert "widget \u00b7 ci \u00b7 after 3d" in markdown
    assert "21d</div>" in page
    assert '<span class="age-new">new</span>' in page


def test_headline_strip_and_do_first_lead_the_brief():
    f = finding()
    brief = Brief(
        items=[BriefItem("Fix the build", "high", [f.id, "ci:widget:ghost"], "It is red.", "Go.")]
    )
    diff = Diff(persisting=[f], first_seen={f.id: NOW})
    markdown, page = both(facts([f]), diff, brief)
    for text in (markdown, page):
        positions = [
            text.index(marker)
            for marker in ("One thing needs you today", "still open", "Do first", "Still open")
        ]
        assert positions == sorted(positions)
        assert "Fix the build" in text and "It is red." in text and "Go." in text
        assert "ghost" not in text
    assert "[widget](https://github.com/octo/widget/actions) (ci)" in markdown


def test_empty_sections_are_omitted():
    f = finding()
    diff = Diff(persisting=[f], first_seen={f.id: NOW})
    markdown, page = both(facts([f]), diff)
    for text in (markdown, page):
        for absent in (
            "Do first",
            "New since last night",
            "Resolved since last night",
            "Could not check",
            "Proposed issues",
            "Baseline",
            "clean:",
        ):
            assert absent not in text
        assert "Still open" in text
        assert "Fleet" in text
        assert "Spend" in text
    assert not re.search(r"\bnone\b", markdown, re.IGNORECASE)


def test_nothing_at_all_still_renders():
    markdown, page = both(facts([], repos=["widget", "gadget"]), Diff())
    assert "2 repos clean: gadget, widget" in markdown
    assert "2 repos clean: gadget, widget" in page
    assert "Nothing open across 2 repos." in markdown


def test_fleet_wide_findings_collapse_into_one_row():
    shared = fleet_wide(12)
    single = finding("ci", "widget-03", "red", "medium", "CI is red")
    found = [*shared, single]
    diff = Diff(persisting=found, first_seen={f.id: "2026-11-20T06:00:00+00:00" for f in found})
    markdown, page = both(facts(found), diff)
    assert markdown.count("Actions not pinned to a SHA") == 1
    assert page.count("Actions not pinned to a SHA") == 1
    assert "**12 repos** \u00b7 actions \u00b7 10d" in markdown
    assert "<b>12 repos</b>" in page
    row = next(line for line in markdown.splitlines() if line.startswith("  widget-01"))
    assert row.split(", ") == [
        f"  widget-{i:02d}" if i == 1 else f"widget-{i:02d}" for i in range(1, 13)
    ]
    assert "**MEDIUM** (13)" in markdown
    assert markdown.count("CI is red") == 1


def test_collapse_needs_enough_repos_and_matching_titles():
    few = fleet_wide(3)
    counted = [
        finding("backlog", f"widget-{i:02d}", "dependabot", "low", f"{i} open Dependabot PRs")
        for i in range(1, 6)
    ]
    unlike = [
        finding("vulns", f"widget-{i:02d}", "same-key", "low", title)
        for i, title in enumerate(["one thing", "another longer thing", "third", "and a fourth"], 1)
    ]
    found = [*few, *counted, *unlike]
    diff = Diff(persisting=found, first_seen={f.id: NOW for f in found})
    markdown, _ = both(facts(found), diff)
    assert markdown.count("Actions not pinned to a SHA") == 3
    assert "N open Dependabot PRs \u00b7 **5 repos**" in markdown
    assert "another longer thing" in markdown and "and a fourth" in markdown


def test_severity_groups_are_worst_first_then_by_repo():
    found = [
        finding(repo="widget-b", key="l", severity="low", title="Low thing"),
        finding(repo="widget-b", key="c", severity="critical", title="Critical thing b"),
        finding(repo="widget-a", key="c", severity="critical", title="Critical thing a"),
        finding(repo="widget-a", key="m", severity="medium", title="Medium thing"),
    ]
    diff = Diff(persisting=found, first_seen={f.id: NOW for f in found})
    markdown, page = both(facts(found), diff)
    for text in (markdown, page):
        order = [
            text.index(t)
            for t in ("Critical thing a", "Critical thing b", "Medium thing", "Low thing")
        ]
        assert order == sorted(order)
    assert 'class="badge critical">CRITICAL<' in page


def test_fleet_table_sorted_worst_first_with_clean_summary():
    found = [
        finding("deps", "widget-low", "a", "low"),
        finding("ci", "widget-crit", "a", "critical"),
        finding("ci", "widget-crit", "b", "high"),
        finding("vulns", "widget-high", "a", "high"),
    ]
    repos = ["widget-low", "widget-crit", "widget-high", "widget-ok-1", "widget-ok-2"]
    diff = Diff(persisting=found, first_seen={f.id: NOW for f in found})
    markdown, page = both(facts(found, repos=repos), diff)
    table = [line for line in markdown.splitlines() if line.startswith("| [")]
    assert [line.split("]")[0][3:] for line in table] == [
        "widget-crit",
        "widget-high",
        "widget-low",
    ]
    assert (
        table[0]
        == "| [widget-crit](https://github.com/octo/widget-crit) | CRITICAL | 2 |  |  |  |  |  | 2 |"
    )
    assert "| Repo | Worst | ci | backlog | deps | vulns | actions | settings | Total |" in markdown
    assert "2 repos clean: widget-ok-1, widget-ok-2" in markdown
    assert "2 repos clean: widget-ok-1, widget-ok-2" in page
    assert page.count("<tr><td>") == 3


# -- could not check ------------------------------------------------------------


def test_unread_and_errors_are_never_presented_as_clean():
    seen = finding("ci", "widget-a", "red", "high", "CI is red")
    unread = finding("vulns", "widget-b", "cve", "critical", "Unread advisory")
    errors = [
        CollectorError("vulns", "widget-b", "OSV timed out"),
        CollectorError("deps", "widget-c", "HTTP 403"),
    ]
    diff = Diff(
        persisting=[seen],
        unread=[unread],
        first_seen={seen.id: NOW, unread.id: "2026-11-25T06:00:00+00:00"},
    )
    f = facts([seen], repos=["widget-a", "widget-b", "widget-c", "widget-d"], errors=errors)
    markdown, page = both(f, diff)
    for text in (markdown, page):
        assert "Could not check" in text
        assert "Read it as unknown, not as clean." in text
        assert "OSV timed out" in text and "HTTP 403" in text
        assert "Unread advisory" in text
        assert "none were counted as resolved" in text
        assert "1 repo clean: widget-d" in text
        clean_line = next(line for line in text.splitlines() if "clean:" in line)
        assert "widget-b" not in clean_line and "widget-c" not in clean_line
    assert "**3 could not check**" in markdown
    assert "Open now: 1 critical, 1 high" in markdown
    rows = {
        line.split("]")[0][3:]: line for line in markdown.splitlines() if line.startswith("| [")
    }
    assert rows["widget-b"].split(" | ")[1] == "CRITICAL"
    assert " 1? " in rows["widget-b"]
    assert rows["widget-c"].split(" | ")[1:5] == ["?", "", "", "?"]
    assert '<li class="warn">' in page


def test_fleet_wide_error_or_skipped_collector_qualifies_the_clean_line():
    seen = finding("ci", "widget-a", "red", "high")
    errors = [CollectorError("vulns", None, "collector crashed")]
    diff = Diff(persisting=[seen], first_seen={seen.id: NOW})
    f = facts(
        [seen],
        repos=["widget-a", "widget-b"],
        errors=errors,
        collectors=["ci", "backlog", "deps", "vulns", "actions"],
    )
    markdown, page = both(f, diff)
    for text in (markdown, page):
        assert "repo clean" not in text and "repos clean" not in text
        assert "1 repo with nothing found, but not checked by vulns, settings: widget-b" in text
        assert "Collectors not run this time:" in text
        assert "all repos" in text and "collector crashed" in text
    assert "**2 could not check**" in markdown


# -- proposed issues and spend ----------------------------------------------------


def test_proposed_issues_body_is_collapsed_in_html_and_indented_in_markdown():
    f = finding()
    body = "Context\n\nDo the thing with `uv lock`.\n<b>bold</b> @someone\n"
    brief = Brief(proposed_issues=[ProposedIssue("widget", "Prompt: Fix the build", body, [f.id])])
    diff = Diff(persisting=[f], first_seen={f.id: NOW})
    markdown, page = both(facts([f]), diff, brief)
    assert "### Prompt: Fix the build" in markdown
    assert "Repo: widget \u00b7 covers 1 finding" in markdown
    assert (
        "\n\n    Context\n\n    Do the thing with `uv lock`.\n    <b>bold</b> @someone\n"
        in markdown
    )
    assert "<details><summary><b>Prompt: Fix the build</b>" in page
    assert (
        "<pre>Context\n\nDo the thing with `uv lock`.\n&lt;b&gt;bold&lt;/b&gt; @someone</pre>"
        in page
    )
    assert "<b>bold</b>" not in page
    assert "<details open" not in page


def test_spend_for_an_agent_run():
    markdown, page = both(facts([]), Diff())
    for text in (markdown, page):
        assert (
            "This run: $0.37 \u00b7 claude-test \u00b7 4 turns \u00b7 1,200 tokens in, 300 out"
            in text
        )
        assert "2026-11 to date: $4.12 of $100.00 budget (4%), over 14 runs" in text
        assert "Projected month end: $4.12" in text
        assert "over budget" not in text
    assert 'style="width:4%"' in page


def test_spend_for_a_deterministic_run_shows_notes():
    brief = Brief(
        mode="deterministic",
        model=None,
        cost_usd=None,
        input_tokens=0,
        output_tokens=0,
        turns=0,
        notes=["Agent skipped: no credentials."],
    )
    markdown, page = both(facts([]), Diff(), brief, spend(last_run_usd=None))
    for text in (markdown, page):
        assert "no model was used" in text
        assert "Agent skipped: no credentials." in text
        assert "claude-test" not in text


def test_spend_warns_when_projection_passes_the_budget():
    over = spend(month_to_date_usd=60.0, projected_month_usd=120.0)
    markdown, page = both(facts([]), Diff(), None, over)
    assert "At this rate the month ends over budget." in markdown
    assert "At this rate the month ends over budget." in page
    spent = spend(month_to_date_usd=101.0, projected_month_usd=130.0)
    markdown, page = both(facts([]), Diff(), None, spent)
    assert "The monthly budget is spent." in markdown
    assert 'style="width:100%"' in page


# -- untrusted text ---------------------------------------------------------------


def injected():
    bad = finding(
        "backlog",
        "widget",
        "stale:pr-12",
        "low",
        EVIL,
        detail=f"Detail says {EVIL} and see https://evil.example/x",
        url="javascript:alert(1)",
    )
    brief = Brief(
        headline=f"Headline {EVIL}",
        summary=f"Summary {EVIL}",
        items=[BriefItem(EVIL, "high", [bad.id], EVIL, EVIL)],
        proposed_issues=[ProposedIssue("widget", f"Prompt: {EVIL}", EVIL, [bad.id])],
        notes=[EVIL],
    )
    errors = [CollectorError("backlog", "widget", EVIL)]
    diff = Diff(new=[bad], first_seen={bad.id: NOW})
    return facts([bad], errors=errors), diff, brief


def test_injection_is_escaped_in_html():
    f, diff, brief = injected()
    page = render_html(f, diff, brief, spend())
    assert "&lt;script&gt;alert(1)&lt;/script&gt; | @someone [x](javascript:alert(1))" in page
    assert "<script" not in page.lower()
    assert not re.search(r"""href\s*=\s*["']?\s*javascript:""", page, re.IGNORECASE)
    assert "evil.example" in page
    assert 'href="https://evil.example' not in page
    # The only tags in the page are the ones the renderer writes.
    tags = set(re.findall(r"<([a-zA-Z][a-zA-Z0-9]*)", page))
    assert "script" not in tags and "img" not in tags and "iframe" not in tags


def test_injection_is_neutralized_in_markdown():
    f, diff, brief = injected()
    markdown = render_markdown(f, diff, brief, spend())
    body_block = "    " + EVIL
    assert body_block in markdown  # the issue body sits in a literal indented block
    rest = markdown.replace(body_block, "")
    assert "<script" not in rest
    assert "@someone" not in rest
    assert "[x](" not in rest
    assert not re.search(r"(?<!\\)\]\(javascript:", rest)
    assert not re.search(
        r"(?<!\\)\|", "\n".join(line for line in rest.splitlines() if "alert" in line)
    )
    assert "https://evil.example" not in rest
    assert (
        r"&lt;script&gt;alert(1)&lt;/script&gt; \| @"
        + "\u200b"
        + r"someone \[x\](javascript:alert(1))"
        in rest
    )


def test_md_neutralizes_the_usual_suspects():
    zwsp = "\u200b"
    assert md("a | b") == r"a \| b"
    assert md("`code` *bold* _it_ ~s~") == r"\`code\` \*bold\* \_it\_ \~s\~"
    assert md("<img src=x>") == "&lt;img src=x&gt;"
    assert md("ping @someone") == f"ping @{zwsp}someone"
    assert md("see #12 and http://x.example") == f"see \\#{zwsp}12 and http:{zwsp}//x.example"
    assert md("WWW.example.com") == f"WWW{zwsp}.example.com"
    assert md("![a](b)") == r"!\[a\](b)"
    assert md("line one\nline two\x00\x1b[31m") == r"line one line two \[31m"
    assert md("- item") == r"\- item"
    assert md("1. item") == r"1\. item"
    assert md("# heading") == r"\# heading"
    assert md("a\u202eb") == "a b"


def test_pipe_in_a_repo_or_title_cannot_break_the_fleet_table():
    f = finding(repo="wid|get", title="a | b")
    diff = Diff(persisting=[f], first_seen={f.id: NOW})
    markdown = render_markdown(facts([f], repos=["wid|get"]), diff, Brief(), spend())
    row = next(line for line in markdown.splitlines() if line.startswith("| wid"))
    assert len(re.findall(r"(?<!\\)\|", row)) == 10
    assert "github.com/octo/wid" not in markdown


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/x",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "//example.com/x",
        "HTTPS://example.com/x",
        "https://",
        "https://user@example.com/x",
        'https://example.com/"onmouseover="alert(1)',
        "https://example.com/a b",
        "https://example.com/x\n",
        " https://example.com/x",
        None,
        17,
    ],
)
def test_unsafe_urls_are_not_links(url):
    assert safe_url(url) is None
    f = finding(title="Plain title", url=url)
    diff = Diff(new=[f], first_seen={f.id: NOW})
    markdown, page = both(facts([f]), diff)
    assert "Plain title" in page and "Plain title" in markdown
    assert ">Plain title</a>" not in page
    assert "[Plain title](" not in markdown
    assert "onmouseover" not in page
    assert "example.com" not in page and "example.com" not in markdown


def test_https_urls_are_links_and_escaped():
    url = "https://github.com/octo/widget/pull/3?a=1&b=(2)"
    assert safe_url(url) == url
    f = finding(title="Linked title", url=url)
    diff = Diff(new=[f], first_seen={f.id: NOW})
    markdown, page = both(facts([f]), diff)
    assert (
        '<a href="https://github.com/octo/widget/pull/3?a=1&amp;b=(2)" '
        'rel="noopener noreferrer">Linked title</a>'
    ) in page
    assert "[Linked title](https://github.com/octo/widget/pull/3?a=1&b=%282%29)" in markdown


# -- the HTML file itself ---------------------------------------------------------


def rich():
    shared = fleet_wide(6)
    new = finding("vulns", "widget-01", "cve", "critical", "New advisory", detail="Pinned.")
    gone = finding("ci", "widget-02", "red", "high", "Was red")
    unread = finding("deps", "widget-03", "alerts", "medium", "Unread alerts")
    found = [*shared, new]
    diff = Diff(
        new=[new],
        persisting=shared,
        resolved=[gone],
        unread=[unread],
        first_seen={f.id: "2026-11-20T06:00:00+00:00" for f in [*found, gone, unread]},
    )
    brief = Brief(
        items=[BriefItem("Upgrade it", "critical", [new.id], "Because.", "Do it.")],
        proposed_issues=[ProposedIssue("widget-01", "Prompt: Upgrade it", "Body.", [new.id])],
        notes=["A note."],
    )
    errors = [CollectorError("deps", "widget-03", "HTTP 502")]
    repos = [f"widget-{i:02d}" for i in range(1, 9)]
    return facts(found, repos=repos, errors=errors), diff, brief


def test_html_is_self_contained():
    f, diff, brief = rich()
    page = render_html(f, diff, brief, spend())
    assert page.startswith("<!doctype html>")
    assert "<script" not in page.lower()
    assert "<link" not in page.lower() and "<img" not in page.lower()
    assert "@import" not in page and "url(" not in page and "src=" not in page
    assert "prefers-color-scheme:dark" in page
    assert 'name="viewport"' in page
    assert "default-src 'none'" in page
    assert not re.search(r"\son[a-z]+\s*=", page)

    allowed = {f"https://github.com/octo/{repo.name}" for repo in f.repos}
    allowed |= {
        x.url for group in (diff.new, diff.persisting, diff.resolved, diff.unread) for x in group
    }
    hrefs = set(re.findall(r'href="([^"]*)"', page))
    external = {h for h in hrefs if not h.startswith("#")}
    assert external <= allowed
    assert external
    # Every URL in the file is one of those hrefs: nothing else is referenced.
    assert len(re.findall(r"https?://", page)) == len(re.findall(r'href="https://', page))
    assert "http://" not in page


def test_severity_is_always_a_text_label():
    f, diff, brief = rich()
    page = render_html(f, diff, brief, spend())
    for severity, label in re.findall(r'<span class="badge (\w+)">([^<]*)</span>', page):
        assert label == severity.upper()
    assert page.count('class="badge') >= 5


def _luminance(color: str) -> float:
    channels = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_colors_pass_wcag_aa(theme):
    page = PAGE_COLORS[theme]
    for severity, (background, text) in BADGE_COLORS[theme].items():
        assert contrast(background, text) >= 4.5, (theme, severity)
    for name in ("text", "muted", "link", "accent"):
        for surface in ("bg", "card"):
            assert contrast(page[name], page[surface]) >= 4.5, (theme, name, surface)
    for name in ("warn_text",):
        assert contrast(page[name], page["warn_bg"]) >= 4.5, (theme, name)
    # Badges inside the warning panel still read against their own fill, and
    # the muted zero in a table cell is the faintest text on a card.
    assert contrast(page["warn_line"], page["warn_bg"]) >= 3.0


def test_output_is_deterministic_and_clockless():
    f, diff, brief = rich()
    first = both(f, diff, brief)
    second = both(f, diff, brief)
    assert first == second
    f2, diff2, brief2 = rich()
    assert both(f2, diff2, brief2) == first
    for text in first:
        assert "2026-11-30 06:00 UTC" in text
        assert text.endswith("\n") and not text.endswith("\n\n")


def test_no_en_or_em_dashes_in_output():
    f, diff, brief = rich()
    for text in both(f, diff, brief):
        assert "\u2013" not in text and "\u2014" not in text


def test_real_brief_dataclasses_render_if_triage_has_landed():
    triage = pytest.importorskip("muster.triage")
    f, diff, _ = rich()
    brief = triage.deterministic_brief(f, diff)
    markdown, page = both(f, diff, brief)
    assert "no model was used" in markdown
    assert "no model was used" in page


# -- spend, when the agent failed ---------------------------------------------


def test_spend_shows_what_a_failed_agent_attempt_cost():
    brief = Brief(mode="deterministic", cost_usd=1.5, model="claude-test", turns=40)
    markdown, page = both(facts([]), Diff(), brief)
    for text in (markdown, page):
        assert "This run: $1.50 · claude-test · 40 turns" in text
        assert "The agent attempt failed, so the brief is deterministic." in text
        assert "cost nothing" not in text and "no model was used." not in text


def test_spend_says_so_when_the_cost_of_an_attempt_is_unknown():
    brief = Brief(mode="deterministic", cost_usd=None, turns=3, input_tokens=900, output_tokens=40)
    brief.cost_unknown = True
    markdown, page = both(facts([]), Diff(), brief)
    for text in (markdown, page):
        assert "This run: cost unknown (the agent session ended before reporting it)" in text
        assert "900 tokens in, 40 out" in text
        assert "The totals below do not include this attempt." in text
        assert "cost nothing" not in text


# -- one package, many advisories ----------------------------------------------


def advisory(repo, package, number, severity, version="12.3.0", fixed=None):
    return finding(
        "vulns",
        repo,
        f"PyPI/{package}/GHSA-{number:04d}",
        severity,
        f"{package} {version}: bug number {number} (GHSA-{number:04d})",
        detail="Pinned in uv.lock.",
        evidence={
            "package": package,
            "ecosystem": "PyPI",
            "group": f"PyPI/{package}",
            "installed": [version],
            "advisory": f"GHSA-{number:04d}",
            "summary": f"bug number {number}",
            "lockfiles": ["uv.lock"],
            "fixed": fixed or ["12.4.1"],
        },
        url=f"https://github.com/advisories/GHSA-{number:04d}",
    )


def pillow(repo="home"):
    return [advisory(repo, "pillow", n, "high" if n < 29 else "medium") for n in range(43)]


def test_one_packages_advisories_are_one_row_counted_once():
    many = pillow()
    red = finding("ci", "home", "red", "high", "CI is red")
    other = advisory("home", "jinja2", 900, "medium", "3.1.0")
    found = [*many, red, other]
    diff = Diff(persisting=found, first_seen={f.id: "2026-11-25T06:00:00+00:00" for f in found})
    markdown, page = both(facts(found, repos=["home"]), diff)
    title = "pillow 12.3.0: 43 advisories (29 high, 14 medium)"
    for text in (markdown, page):
        assert text.count(title) == 1
        assert "Upgrading to 12.4.1 clears all 43." in text
        # Every advisory is still there, linked.
        assert text.count("https://github.com/advisories/GHSA-00") == 43
        assert "Several advisories against one package in one repo count once" in text
    # The strip, the headings, the open line, and the fleet table agree: 3.
    assert "**3 still open**" in markdown
    assert "## Still open (3)" in markdown
    assert "**HIGH** (2)" in markdown and "**MEDIUM** (1)" in markdown
    assert "Open now: 2 high, 1 medium, across 1 repo." in markdown
    row = next(line for line in markdown.splitlines() if line.startswith("| [home]"))
    assert row.split(" | ")[1:] == ["HIGH", "1", "", "", "2", "", "", "3 |"]
    # Markdown: a compact indented list, one line per severity.
    lines = markdown.splitlines()
    at = next(i for i, line in enumerate(lines) if title in line)
    assert lines[at].startswith(f"- {md(title)} · home · vulns · ")
    assert lines[at + 2].startswith("  - high (29): [GHSA-0000](https://github.com/advisories/GHSA-0000), ")
    assert lines[at + 3].startswith("  - medium (14): [GHSA-0029](")
    # A lone advisory is an ordinary row.
    assert "[jinja2 3.1.0: bug number 900 (GHSA-0900)](" in markdown
    # HTML: the advisories sit in a <details> under the roll-up.
    assert f'<details class="pkg"><summary>{title}</summary><ul class="adv">' in page
    assert page.count("<li><span class=\"badge high\">HIGH</span> <a href") == 29
    assert "bug number 7</li>" in page
    assert '<span class="n">3</span>' in page


def test_new_advisories_group_apart_from_the_ones_already_open():
    many = pillow()
    diff = Diff(new=many[:2], persisting=many[2:], first_seen={f.id: NOW for f in many})
    markdown, _ = both(facts(many, repos=["home"]), diff)
    assert "**1 new**" in markdown and "**1 still open**" in markdown
    assert "pillow 12.3.0: 2 advisories (2 high)" in markdown
    assert "pillow 12.3.0: 41 advisories (27 high, 14 medium)" in markdown
    assert "Open now: 1 high, across 1 repo." in markdown


def test_do_first_compacts_many_findings_in_one_repo():
    many = pillow()
    red = finding("ci", "widget", "red", "high", "CI is red")
    item = BriefItem("Upgrade pillow", "high", [*(f.id for f in many), red.id], "Why.", "Do it.")
    found = [*many, red]
    markdown, page = both(facts(found), Diff(persisting=found), Brief(items=[item]))
    assert (
        "Findings: [home](https://github.com/octo/home) (vulns ×43),"
        " [widget](https://github.com/octo/widget/actions) (ci)" in markdown
    )
    assert markdown.count("and 35 more") == 0
    assert '<a href="https://github.com/octo/home" rel="noopener noreferrer">home</a>' in page
    assert "(vulns ×43)" in page


# -- left the fleet -------------------------------------------------------------


def test_departed_findings_get_their_own_section_and_are_not_fixes():
    gone = [finding("ci", "old", "red", "high", "CI is red"), *pillow("old")]
    fixed = finding("deps", "widget", "dependabot-config", "low", "No Dependabot config")
    diff = Diff(resolved=[fixed], departed=gone, first_seen={f.id: NOW for f in [*gone, fixed]})
    markdown, page = both(facts([], repos=["widget"]), diff)
    line = "2 findings in old were closed because the repo is no longer checked (worst: high)."
    assert "## Left the fleet (2)" in markdown and f"- {line}" in markdown
    assert "## Resolved since last night (1)" in markdown
    resolved = markdown[markdown.index("## Resolved") : markdown.index("## Left the fleet")]
    assert "No Dependabot config" in resolved and "CI is red" not in resolved
    assert "**1 resolved**" in markdown and "**2 left the fleet**" in markdown
    assert 'id="departed"' in page and "Closed without being fixed" in page
    assert "pillow" not in markdown  # a count is enough for a repo that is gone
    # No departed findings, no section.
    assert "Left the fleet" not in both(facts([]), Diff(resolved=[fixed]))[0]


# -- scoped errors ----------------------------------------------------------------


def test_could_not_check_names_the_check_when_an_error_has_one():
    errors = [
        CollectorError("deps", "widget", "HTTP 403", check="alerts"),
        CollectorError("ci", "widget", "timed out"),
    ]
    markdown, page = both(facts([], errors=errors), Diff())
    assert "- deps · widget · alerts check only: HTTP 403" in markdown
    assert "- ci · widget: timed out" in markdown
    assert "<b>deps · widget · alerts check only</b>: HTTP 403" in page


def test_repos_sharing_one_exact_title_collapse_even_when_the_key_has_other_titles():
    plain = [finding("deps", f"widget-{i}", "dependabot-config", "low", "No Dependabot config") for i in range(5)]
    odd = finding("deps", "gadget", "dependabot-config", "low", "Dependabot config does not cover pip")
    found = [*plain, odd]
    markdown, _ = both(facts(found), Diff(persisting=found))
    assert "- No Dependabot config · **5 repos** · deps" in markdown
    assert "Dependabot config does not cover pip](" in markdown
    assert "## Still open (6)" in markdown


def test_the_same_error_in_many_repos_is_one_line_but_still_counted_per_repo():
    errors = [CollectorError("ci", f"widget-{i}", "rate limit exceeded (HTTP 403)") for i in range(3)]
    errors.append(CollectorError("ci", "gadget", "timed out"))
    markdown, page = both(facts([], errors=errors), Diff())
    line = "- ci · 3 repos (widget-0, widget-1, widget-2): rate limit exceeded (HTTP 403)"
    assert line in markdown and "- ci · gadget: timed out" in markdown
    assert markdown.count("rate limit exceeded") == 1
    assert "**4 could not check**" in markdown
    assert 'Errors <span class="n">4</span>' in page
