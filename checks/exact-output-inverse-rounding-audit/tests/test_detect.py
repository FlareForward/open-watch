from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECK_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = CHECK_ROOT / "fixtures"
CHECK = CHECK_ROOT / "check.py"
RULE1 = "EXACT_OUTPUT_INVERSE_NO_INPUT_FLOOR"
RULE2 = "INVARIANT_FLOOR_CONSTANT_ADMIN_ONLY"


def run_check(target: Path, check: Path = CHECK) -> dict:
    completed = subprocess.run(
        [sys.executable, str(check), str(target), "--json"],
        cwd=CHECK_ROOT,
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(completed.stdout)


class ExactOutputInverseRoundingTests(unittest.TestCase):
    def test_join_fixture_reports_inverse_floor_and_admin_only_floor(self) -> None:
        payload = run_check(FIXTURES / "positive_exact_output_join.sol")
        self.assertEqual(payload["status"], "FINDINGS")
        pairs = {(item["rule_id"], item["function"]) for item in payload["findings"]}
        self.assertIn((RULE1, "joinExactSharesOut"), pairs)
        self.assertIn((RULE2, "configure"), pairs)

        inverse = next(item for item in payload["findings"] if item["rule_id"] == RULE1)
        self.assertIn("non-zero guard", inverse["why_not_a_floor"])
        self.assertIn("upper bound on input size", inverse["why_not_a_floor"])

    def test_initial_liquidity_burn_is_clean(self) -> None:
        payload = run_check(FIXTURES / "negative_initial_liquidity_burn.sol")
        self.assertEqual(payload["status"], "SCANNED_CLEAN")
        self.assertEqual(payload["findings"], [])

    def test_empty_directory_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            payload = run_check(Path(temporary))
        self.assertEqual(payload["status"], "NO_SOLIDITY_FILES_FOUND")
        self.assertIsNone(payload["finding_count"])

    def test_nonzero_guard_mutation_removes_the_join_finding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            mutant = Path(temporary) / "check.py"
            shutil.copy2(CHECK, mutant)
            source = mutant.read_text(encoding="utf-8")
            needle = "NON_ZERO_GUARD_IS_NOT_FLOOR = True"
            self.assertIn(needle, source)
            mutant.write_text(
                source.replace(needle, "NON_ZERO_GUARD_IS_NOT_FLOOR = False"),
                encoding="utf-8",
            )
            payload = run_check(FIXTURES / "positive_exact_output_join.sol", mutant)

        pairs = {(item["rule_id"], item["function"]) for item in payload["findings"]}
        self.assertNotIn((RULE1, "joinExactSharesOut"), pairs)


if __name__ == "__main__":
    unittest.main()
