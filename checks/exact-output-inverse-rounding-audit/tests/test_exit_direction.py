from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path


CHECK_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = CHECK_ROOT / "fixtures"
CHECK = CHECK_ROOT / "check.py"
RULE1 = "EXACT_OUTPUT_INVERSE_NO_INPUT_FLOOR"


def run_check(target: Path) -> dict:
    completed = subprocess.run(
        [sys.executable, str(CHECK), str(target), "--json"],
        cwd=CHECK_ROOT,
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(completed.stdout)


class ExitDirectionTests(unittest.TestCase):
    def test_exit_fixture_reports_exact_asset_output(self) -> None:
        payload = run_check(FIXTURES / "positive_exact_output_exit.sol")
        findings = [
            item
            for item in payload["findings"]
            if item["rule_id"] == RULE1 and item["function"] == "exitExactAssetOut"
        ]
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(finding["input_variable"], "shareAmountIn")
        self.assertEqual(finding["output_parameter"], "assetAmountOut")
        self.assertIn("upper bound on the caller-specified output", finding["why_not_a_floor"])

    def test_absolute_input_floor_is_clean(self) -> None:
        payload = run_check(FIXTURES / "negative_absolute_input_floor.sol")
        self.assertEqual(payload["status"], "SCANNED_CLEAN")
        self.assertEqual(payload["findings"], [])

    def test_check_has_no_fixture_specific_identifiers(self) -> None:
        source = CHECK.read_text(encoding="utf-8")
        for token in ("ShapedJoinPool", "ShapedExitPool", "joinExactSharesOut", "exitExactAssetOut"):
            with self.subTest(token=token):
                self.assertNotIn(token, source)


if __name__ == "__main__":
    unittest.main()
