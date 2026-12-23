"""examples/nightly.yml, exercised as far as it can be without Actions.

The shell of its steps runs here under bash, the way the runner calls it, with
stand-ins for pip, git, and muster. What this cannot cover is GitHub's side:
the cache round trip, the expressions in `if:`, and the real tokens.
"""

import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
TEXT = (ROOT / "examples" / "nightly.yml").read_text()
DOC = yaml.safe_load(TEXT)
JOB = DOC["jobs"]["run"]
STEPS = JOB["steps"]


def step(name):
    (found,) = [s for s in STEPS if s.get("name") == name]
    return found


def uses(prefix):
    (found,) = [s for s in STEPS if s.get("uses", "").startswith(prefix)]
    return found


@pytest.fixture
def sh(tmp_path):
    """Run one step's script; returns (exit code, stdout, calls made, files)."""
    work, bin_dir = tmp_path / "work", tmp_path / "bin"
    work.mkdir()
    bin_dir.mkdir()
    calls = tmp_path / "calls"
    calls.touch()
    for tool in ("pip", "git", "muster"):
        fake = bin_dir / tool
        fake.write_text(
            f'#!/bin/bash\nprintf "%s\\n" "{tool} $*" >> "{calls}"\n'
            f'[ "{tool}" = muster ] && exit "${{FAKE_STATUS:-0}}"\nexit 0\n'
        )
        fake.chmod(0o755)

    def run(name, state=None, **env):
        for path, text in (state or {}).items():
            target = work / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        output, summary = tmp_path / "output", tmp_path / "summary"
        output.touch()
        summary.touch()
        done = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step(name)["run"]],
            check=False,
            cwd=work,
            env={
                "PATH": f"{bin_dir}:{os.environ['PATH']}",
                "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(summary),
                **env,
            },
            capture_output=True,
            text=True,
            timeout=30,
        )
        return done.returncode, done.stdout, calls.read_text(), output.read_text(), summary

    return run


# -- structure ----------------------------------------------------------------


def test_actions_from_outside_github_are_pinned_to_a_commit():
    for used in (s["uses"] for s in STEPS if "uses" in s):
        assert used.startswith("actions/") or re.search(r"@[0-9a-f]{40}$", used), used


def test_the_history_is_restored_before_and_saved_after_the_run():
    order = [s.get("name") or s["uses"].split("@")[0] for s in STEPS]
    wanted = [
        "actions/cache/restore",
        "Require the history",
        "Roll call",
        "actions/cache/save",
        "Fail when the brief is incomplete",
    ]
    assert [name for name in order if name in wanted] == wanted
    restore, save = uses("actions/cache/restore")["with"], uses("actions/cache/save")["with"]
    assert restore["path"] == save["path"] == "state/state.db"
    assert restore["key"] == save["key"]
    assert save["key"].startswith(restore["restore-keys"])
    assert JOB["env"]["MUSTER_STATE_DIR"] == "state"


def test_nothing_is_saved_when_there_is_no_history():
    assert "hashFiles('state/state.db') != ''" in uses("actions/cache/save")["if"]


def test_the_artifact_has_what_muster_file_reads():
    paths = uses("actions/upload-artifact")["with"]["path"].split()
    assert {"state/brief.json", "state/facts.json"} <= set(paths)


def test_the_job_fails_last_and_only_on_an_incomplete_brief():
    assert STEPS[-1] is step("Fail when the brief is incomplete")
    assert STEPS[-1]["if"] == "steps.muster.outputs.status == '3'"
    assert step("Roll call")["id"] == "muster"


def test_the_pace_defaults_to_none_and_the_timeout_outlasts_a_quota_reset():
    assert step("Roll call")["env"]["MUSTER_PACE"] == "${{ vars.MUSTER_PACE || '0' }}"
    assert JOB["timeout-minutes"] >= 75


# -- the steps, run -----------------------------------------------------------


@pytest.mark.parametrize(
    ("state", "bootstrap", "code"),
    [
        ({"state/state.db": "x"}, "false", 0),
        ({}, "true", 0),
        ({}, "false", 1),
        ({}, "", 1),
    ],
)
def test_a_missing_history_stops_the_job_unless_bootstrapping(sh, state, bootstrap, code):
    got, out, *_ = sh("Require the history", state, BOOTSTRAP=bootstrap)
    assert got == code
    assert ("::error::" in out) is (code == 1)


@pytest.mark.parametrize("source", ["", "git+https://github.com/octo/muster"])
def test_an_unpinned_source_is_not_installed(sh, source):
    code, out, calls, *_ = sh("Install", MUSTER_SOURCE=source, MUSTER_SOURCE_TOKEN="")
    assert code == 1 and "::error::" in out and calls == ""


def test_dependencies_are_installed_by_hash_and_muster_without_resolving(sh):
    source = "git+https://github.com/octo/muster@v0.1.0"
    code, _, calls, *_ = sh("Install", MUSTER_SOURCE=source, MUSTER_SOURCE_TOKEN="")
    assert code == 0
    assert [line for line in calls.splitlines() if line.startswith("pip")] == [
        "pip install --require-hashes --no-deps -r requirements.txt",
        f"pip install --no-deps --no-build-isolation muster @ {source}",
    ]


@pytest.mark.parametrize(("status", "code"), [("0", 0), ("3", 0), ("1", 1), ("2", 2)])
def test_only_an_incomplete_brief_lets_the_job_go_on_to_publish(sh, status, code):
    got, _, calls, output, _ = sh("Roll call", FAKE_STATUS=status, MUSTER_PACE="0", NO_AGENT="")
    assert got == code
    assert output == f"status={status}\n"
    assert calls == "muster run --pace 0\n"


def test_the_inputs_reach_muster(sh):
    _, _, calls, *_ = sh("Roll call", MUSTER_PACE="1500", NO_AGENT="--no-agent")
    assert calls == "muster run --pace 1500 --no-agent\n"


def test_the_summary_is_the_brief(sh):
    code, *_, summary = sh("Job summary", {"state/latest.md": "# brief\n"})
    assert code == 0 and summary.read_text() == "# brief\n"


def test_no_brief_means_no_summary_and_no_failure(sh):
    code, *_, summary = sh("Job summary")
    assert code == 0 and summary.read_text() == ""


def test_a_long_brief_is_cut_at_a_line_under_the_limit(sh):
    line = "x" * 99 + "\n"
    code, *_, summary = sh("Job summary", {"state/latest.md": line * 12_000})
    text = summary.read_text()
    assert code == 0 and len(text) < 1024 * 1024
    body, _, notice = text.partition("\n\n**Cut here")
    assert notice and set(body.splitlines()) == {line.strip()}


def test_the_last_step_exits_3(sh):
    code, out, *_ = sh("Fail when the brief is incomplete")
    assert code == 3 and "::error::" in out


# -- the lock file ------------------------------------------------------------


def test_every_locked_package_is_pinned_and_hashed():
    text = (ROOT / "examples" / "requirements.txt").read_text()
    body = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
    entries = re.split(r"\n(?=\S)", body.strip())
    names = set()
    for entry in entries:
        assert re.match(r"[a-z0-9-]+==\S+", entry), entry[:80]
        assert "--hash=sha256:" in entry, entry[:80]
        names.add(entry.split("==")[0])
    assert {"claude-agent-sdk", "httpx", "pyyaml", "setuptools"} <= names


def test_the_build_backend_is_the_one_that_is_locked():
    import tomllib

    build = tomllib.loads((ROOT / "pyproject.toml").read_text())["build-system"]["requires"]
    listed = (ROOT / "examples" / "build.in").read_text().splitlines()
    assert build == [line for line in listed if line and not line.startswith("#")]
