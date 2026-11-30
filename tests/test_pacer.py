"""The request pacer: even spacing, the reserve, and how the CLI picks a pace."""

from __future__ import annotations

import argparse
import subprocess
import types

import pytest

from muster import cli
from muster.config import Config, ConfigError
from muster.gh import GhCli, Pacer


class Clock:
    """A fake clock whose sleep() advances time and records each nap."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start
        self.naps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.naps.append(seconds)
        self.now += seconds


def make(calls_per_hour=0, reserve=0, probes=None, clock=None):
    clock = clock or Clock()
    answers = list(probes or [])
    notes: list[str] = []
    asked: list[float] = []

    def probe():
        asked.append(clock.now)
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer, Exception):
            raise answer
        return answer

    pacer = Pacer(
        calls_per_hour, reserve, clock=clock, wall=clock, sleep=clock.sleep,
        probe=probe, notify=notes.append,
    )
    return pacer, clock, notes, asked


def test_unpaced_never_sleeps_or_probes():
    pacer, clock, notes, asked = make()
    for _ in range(200):
        pacer.wait()
    assert clock.naps == [] and asked == [] and notes == []


def test_requests_are_spaced_evenly():
    pacer, clock, _, _ = make(calls_per_hour=360)  # one every 10 s
    start = clock.now
    for _ in range(4):
        pacer.wait()
    assert clock.naps == [10.0, 10.0, 10.0]  # the first goes at once
    assert clock.now - start == 30.0


def test_time_spent_on_the_request_counts_toward_the_gap():
    pacer, clock, _, _ = make(calls_per_hour=360)
    pacer.wait()
    clock.now += 4.0  # the request itself took 4 s
    pacer.wait()
    assert clock.naps == [6.0]
    clock.now += 60.0  # a long request: no catch-up burst, no sleep
    pacer.wait()
    assert clock.naps == [6.0]


def test_reserve_is_probed_on_the_first_request_and_then_periodically():
    pacer, _, _, asked = make(reserve=1500, probes=[(4000, 0.0)])
    for _ in range(Pacer.PROBE_EVERY * 2 + 1):
        pacer.wait()
    assert len(asked) == 3


def test_below_the_reserve_everything_waits_for_the_reset():
    clock = Clock()
    pacer, clock, notes, asked = make(
        reserve=1500, probes=[(900, clock.now + 600.0), (5000, 0.0)], clock=clock
    )
    pacer.wait()
    assert clock.naps == [605.0]  # until the reset, plus a small margin
    assert len(asked) == 2  # looked again after waking
    assert "900" in notes[0] and "1500" in notes[0] and "10 min" in notes[0]
    assert pacer.paused_seconds == 605.0


def test_a_pause_is_capped_and_gives_up_after_three_looks():
    clock = Clock()
    pacer, clock, notes, asked = make(reserve=1500, probes=[(0, clock.now + 10**9)], clock=clock)
    pacer.wait()
    assert clock.naps == [Pacer.MAX_PAUSE] * 3 and len(asked) == 3 and len(notes) == 3


def test_an_unreadable_allowance_does_not_stall_the_run():
    pacer, clock, notes, _ = make(reserve=1500, probes=[RuntimeError("no network")])
    pacer.wait()
    assert clock.naps == [] and notes == []


def test_ghcli_waits_before_every_request(monkeypatch):
    order: list[str] = []
    pacer = types.SimpleNamespace(wait=lambda: order.append("wait"))

    def fake_run(cmd, **kwargs):
        order.append("request")
        return types.SimpleNamespace(stdout="{}", stderr="", returncode=0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    gh = GhCli("octo", pacer=pacer)
    gh.repo_get("widget")
    gh.file("widget", "README.md")
    assert order == ["wait", "request", "wait", "request"]


def _args(pace=None):
    return argparse.Namespace(pace=pace)


def test_cli_pace_full_run_uses_config_and_partial_runs_flat_out():
    config = Config(owner="octo", github_calls_per_hour=400)
    assert cli._pace(config, _args(), partial=False) == 400
    assert cli._pace(config, _args(), partial=True) == 0
    assert cli._pace(config, _args(pace=0), partial=False) == 0
    assert cli._pace(config, _args(pace=90), partial=True) == 90
    with pytest.raises(ConfigError):
        cli._pace(config, _args(pace=-1), partial=False)


def test_cli_readers_always_carry_the_reserve():
    config = Config(owner="octo", github_calls_per_hour=400, github_reserve=1234)
    spaced, flat = cli._gh(config, 400), cli._gh(config)
    assert spaced.pacer.interval == 9.0 and spaced.pacer.reserve == 1234
    assert flat.pacer.interval == 0.0 and flat.pacer.reserve == 1234
