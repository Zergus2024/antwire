"""Unit tests for AntWire deterministic FeedbackCatchGuard (stagnation & oscillation detection)."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from antwire.feedback_catch import FeedbackCatchGuard
from antwire.types import EutState


class TestFeedbackCatchGuard(unittest.TestCase):
    def test_catches_exact_and_cosmetic_duplicate_proposals(self) -> None:
        guard = FeedbackCatchGuard(max_duplicate_repeats=2, max_attempts_per_family=4)
        d1 = guard.record_failure("t1", "qwen", "def f(x):\n    return x + 1\n", "AssertionError")
        self.assertEqual(d1.status, "PROGRESS")
        self.assertEqual(d1.eut_state, EutState.EXPANDING)
        self.assertFalse(d1.switch_family_recommended)

        # Cosmetic change only (comment + extra spaces) must still trigger HOLD_STAGNATION
        d2 = guard.record_failure("t1", "qwen", "# fixed!\ndef f(x):\n    return  x + 1\n", "AssertionError")
        self.assertEqual(d2.status, "HOLD_STAGNATION")
        self.assertEqual(d2.eut_state, EutState.HOLD)
        self.assertTrue(d2.switch_family_recommended)
        self.assertEqual(d2.duplicate_count, 2)

    def test_catches_family_budget_exhaustion_and_allows_orthogonal_family(self) -> None:
        guard = FeedbackCatchGuard(max_duplicate_repeats=3, max_attempts_per_family=2)
        d1 = guard.record_failure("t2", "qwen", "def f(x): return x")
        self.assertEqual(d1.status, "PROGRESS")
        d2 = guard.record_failure("t2", "qwen", "def f(x): return x * 2")
        self.assertEqual(d2.status, "HOLD_STAGNATION")
        self.assertEqual(d2.eut_state, EutState.HOLD)
        self.assertTrue(d2.switch_family_recommended)

        # Orthogonal family gets its own fresh budget for the same task
        d3 = guard.record_failure("t2", "olmo", "def f(x): return x * 3")
        self.assertEqual(d3.status, "PROGRESS")
        self.assertEqual(d3.tried_families, ("qwen", "olmo"))

    def test_catches_ab_oscillation_cycle(self) -> None:
        guard = FeedbackCatchGuard(max_duplicate_repeats=3, max_attempts_per_family=5)
        self.assertEqual(guard.record_failure("t3", "qwen", "patch_A").status, "PROGRESS")
        self.assertEqual(guard.record_failure("t3", "qwen", "patch_B").status, "PROGRESS")
        d3 = guard.record_failure("t3", "qwen", "patch_A")
        self.assertEqual(d3.status, "HOLD_STAGNATION")
        self.assertIn("oscillation_cycle_detected", d3.reason)


if __name__ == "__main__":
    unittest.main()
