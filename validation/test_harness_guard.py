#!/usr/bin/env python3
"""Prove the silent-failure guards actually fire on the failures that happened.

Two real incidents motivate `harness_guard`, and a guard nobody has watched fail
is a guard nobody knows works:

  * **CRLF-mangled case list** (v8.0) — a sample written with Windows line
    endings leaves `\\r` on every name. Lookups miss, nothing is scanned, and the
    run reports a clean sweep of negatives.
  * **Unparseable files in the batch** (v8.0) — 28 files failed under the wrong
    interpreter, were absent from the tool's report, and would have been scored
    as 28 clean negatives.

The v9 subprocess tests for these shapes drove `validation/score.py` and
`validation/bandit_to_verdicts.py`; both are on the skip list in
`docs/v9-port-plan.md`, so on main the guards are exercised directly here and
are wired into `bench/run_vibebench.py` and `scripts/skill_modes.py`.

Standard library only.
"""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness_guard import (  # noqa: E402
    CaseCountMismatch,
    require_clean_names,
    require_count,
    require_exact_cases,
)

HERE = Path(__file__).resolve().parent
CASES = [("BenchmarkTest00001", "sqli", "true"), ("BenchmarkTest00002", "xss", "false")]


def _run(script: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(HERE / script), *args],
        capture_output=True,
        text=True,
        cwd=HERE,
    )


class GuardUnitTests(unittest.TestCase):
    """The primitives, exercised directly."""

    def test_require_count_passes_on_a_match(self):
        require_count(98, 98, "x")  # must not raise

    def test_require_count_raises_on_a_short_run(self):
        with self.assertRaises(CaseCountMismatch) as ctx:
            require_count(70, 98, "python batch")
        self.assertIn("processed 70", str(ctx.exception))
        self.assertIn("asked for 98", str(ctx.exception))

    def test_require_exact_cases_names_what_went_missing(self):
        with self.assertRaises(CaseCountMismatch) as ctx:
            require_exact_cases({"a", "b"}, {"a", "b", "c"}, "scoring")
        self.assertIn("never processed", str(ctx.exception))
        self.assertIn("c", str(ctx.exception))

    def test_require_exact_cases_catches_a_substitution(self):
        """Equal totals, different sets — the case require_count cannot see."""
        require_count(2, 2, "x")  # count alone is satisfied
        with self.assertRaises(CaseCountMismatch):
            require_exact_cases({"a", "z"}, {"a", "b"}, "scoring")

    def test_require_clean_names_flags_a_trailing_carriage_return(self):
        with self.assertRaises(CaseCountMismatch) as ctx:
            require_clean_names(["BenchmarkTest00001\r"], "sample.csv")
        self.assertIn("stray whitespace", str(ctx.exception))

    def test_require_clean_names_accepts_well_formed_names(self):
        require_clean_names(["BenchmarkTest00001"], "sample.csv")  # must not raise


class CounterfactualTests(unittest.TestCase):
    """The counterfactual, made explicit: this is what used to happen.

    Same mangled verdict names, no sample comparison and no clean-name check.
    Both guards reject them independently, so neither guard is load-bearing alone.
    """

    def test_without_the_guard_a_mangled_run_would_have_scored(self):
        mangled_names = [f"{n}\r" for n, _, _ in CASES]
        with self.assertRaises(CaseCountMismatch):
            require_clean_names(mangled_names, "file-list")
        with self.assertRaises(CaseCountMismatch):
            require_exact_cases(mangled_names, [n for n, _, _ in CASES], "scoring")

    def test_a_short_count_is_rejected(self):
        with self.assertRaises(CaseCountMismatch) as ctx:
            require_count(len(CASES) - 1, len(CASES), "sentinel scan of app-01")
        self.assertIn("processed 1", str(ctx.exception))
        self.assertIn("asked for 2", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
