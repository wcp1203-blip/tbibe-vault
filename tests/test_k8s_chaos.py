"""The fault-tolerance demo's plan and judging, without a cluster."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent.parent / "deploy" / "k8s" / "chaos.py"
_spec = importlib.util.spec_from_file_location("chaos", _PATH)
chaos = importlib.util.module_from_spec(_spec)
sys.modules["chaos"] = chaos  # dataclasses look their module up there
_spec.loader.exec_module(chaos)

Attempt, Phase = chaos.Attempt, chaos.Phase


@pytest.mark.parametrize("n, t", [(3, 2), (5, 3), (4, 4)])
def test_plan_takes_away_exactly_enough(n, t):
    plan = chaos.make_plan(n, t, seed=11, rounds=8)
    assert len(plan.down_to_t) == n - t
    taken = [*plan.down_to_t, plan.below_t]
    assert len(set(taken)) == n - t + 1
    assert set(taken) <= set(range(1, n + 1))
    assert len(plan.deletions) == 8
    assert set(plan.deletions) <= set(range(1, n + 1))


def test_same_seed_same_order():
    assert chaos.make_plan(5, 3, 42, 6) == chaos.make_plan(5, 3, 42, 6)


def test_seed_changes_the_order():
    plans = {repr(chaos.make_plan(5, 3, seed, 6)) for seed in range(20)}
    assert len(plans) > 1


def test_plan_refuses_impossible_thresholds():
    for n, t in [(3, 1), (3, 4)]:
        with pytest.raises(ValueError):
            chaos.make_plan(n, t, 1, 1)


def _phase(expect, start=0.0, steady=10.0, end=30.0):
    return Phase("p", expect, start, steady, end)


def test_only_attempts_inside_the_steady_window_are_judged():
    phase = _phase(chaos.OK)
    attempts = [
        Attempt(5, 11, ok=False, error="transition"),  # started before steady
        Attempt(12, 13, ok=True),
        Attempt(29, 31, ok=False, error="next phase"),  # ends after the phase
    ]
    assert phase.judged(attempts) == [attempts[1]]
    assert chaos.violations(phase, attempts) == []
    assert len(phase.overlapping(attempts)) == 3


def test_a_failure_in_a_decrypting_phase_is_wrong():
    phase = _phase(chaos.OK)
    bad = Attempt(12, 13, ok=False, error="ConnectError()")
    assert chaos.violations(phase, [bad]) == [bad]


def test_below_the_threshold_only_a_key_refusal_is_right():
    phase = _phase(chaos.REFUSED)
    refused = Attempt(12, 13, False, "KeyRetrievalError: fewer than 2", refused=True)
    other = Attempt(14, 15, False, "ConnectError()")
    decrypted = Attempt(16, 17, ok=True)
    assert chaos.violations(phase, [refused, other, decrypted]) == [other, decrypted]


def test_unjudged_phase_has_no_violations():
    assert chaos.violations(_phase(None), [Attempt(12, 13, ok=False)]) == []


def test_recovery_counts_from_the_action_to_the_first_success_after_failures():
    phase = _phase(chaos.OK, start=100, steady=110, end=130)
    attempts = [
        Attempt(99, 101, ok=False),
        Attempt(102, 104, ok=False),
        Attempt(105, 106.5, ok=True),
        Attempt(107, 108, ok=True),
    ]
    assert chaos.recovery(phase, attempts) == pytest.approx(6.5)
    assert chaos.recovery(phase, attempts[:2]) is None


def test_report_says_whether_every_judged_attempt_was_right():
    plan = chaos.make_plan(3, 2, 1, 1)
    good_phase = Phase("baseline", chaos.OK, 0, 0, 10, [(0.0, "steady")])
    refused_phase = Phase("below-t", chaos.REFUSED, 10, 12, 20)
    attempts = [
        Attempt(1, 2, ok=True),
        Attempt(13, 14, False, "KeyRetrievalError: fewer than 2 of 3", refused=True),
    ]
    text, good = chaos.report(plan, [good_phase, refused_phase], attempts)
    assert good
    assert "refused with: KeyRetrievalError: fewer than 2 of 3" in text
    assert "1 of 2 attempts decrypted (50%)" in text

    attempts.append(Attempt(15, 16, ok=True))
    text, good = chaos.report(plan, [good_phase, refused_phase], attempts)
    assert not good
    assert "wrong at 15.0s: decrypted" in text
