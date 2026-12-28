from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from tools import action_summary


def source_document(*checks: tuple[str, str, str]) -> dict:
    return {
        "summary": (
            "3 checks were started on files with no recorded commit on 2026-12-17. "
            "1 examined its subject and found nothing. 1 found something a person must read. "
            "1 could not run: error-check (Slither is not available). No defect is confirmed "
            "by this run. A check reports code that matches a pattern. A person decides "
            "whether it matters. This is not a clearance. It shows which basic checks ran."
        ),
        "schema": "openwatch.sweep.v1",
        "target": "contracts",
        "checks": [
            {
                "name": name,
                "status": status,
                "verdict": verdict,
                "findings": 1 if verdict == "review" else 0,
                "errors": ["Slither was not available"] if verdict == "error" else [],
            }
            for name, status, verdict in checks
        ],
    }


def receipt(color: str, digit: str) -> dict:
    return {
        "subject": {
            "chain": "ethereum",
            "address": "0x" + digit * 40,
        },
        "answer": {
            "color": color,
            "sentence": f"Fixed {color} sentence.",
        },
    }


class ActionSummaryTests(unittest.TestCase):
    def test_summary_orders_rows_and_reports_outputs(self) -> None:
        runner = source_document(
            ("clean-check", "pass", "clean"),
            ("error-check", "SLITHER_UNAVAILABLE", "error"),
            ("review-check", "FINDINGS", "review"),
        )
        runner["documents"] = "openwatch-checks"
        runner["checks"][2].update(findings=197, reason="Read the first match.")
        receipts = [
            (Path("green.json"), receipt("GREEN", "1")),
            (Path("red.json"), receipt("RED", "2")),
        ]

        result = action_summary.build_summary(
            runner, receipts, slither_available=False
        )

        self.assertIn("| Verdict | Check | Places to read | Reason |", result.text)
        self.assertNotIn("| Status |", result.text)
        self.assertNotIn("| Findings |", result.text)
        review_row = "| review | review-check | 197 | Read the first match. |"
        error_row = "| error | error-check | - | Slither was not available |"
        clean_row = "| clean | clean-check | 0 |  |"
        self.assertLess(result.text.index(review_row), result.text.index(error_row))
        self.assertLess(result.text.index(error_row), result.text.index(clean_row))
        self.assertIn("`openwatch-results` artifact", result.text)
        self.assertIn("`openwatch-checks/<check>.json`", result.text)
        self.assertNotIn("did not check who can change", result.text)
        self.assertIn("**GREEN**", result.text)
        self.assertIn("Fixed GREEN sentence.", result.text)
        self.assertIn("**RED**", result.text)
        self.assertIn("Fixed RED sentence.", result.text)
        self.assertIn("An error verdict is never an all-clear.", result.text)
        self.assertIn("1 check could not run", result.text)
        self.assertEqual(result.source_verdicts, "clean=1 review=1 error=1")
        self.assertEqual(
            result.key_answers,
            "ethereum:" + "0x" + "1" * 40 + ":GREEN,ethereum:" + "0x" + "2" * 40 + ":RED",
        )
        self.assertTrue(result.enforce_failed)
        self.assertLess(result.text.index(runner["summary"]), result.text.index("**GREEN**"))
        self.assertLess(result.text.index(runner["summary"]), result.text.index("| Verdict |"))

    def test_review_reason_stays_in_one_cell_and_older_rows_still_render(self) -> None:
        runner = source_document(
            ("first", "review", "review"),
            ("second", "review", "review"),
        )
        runner["checks"][0].update(findings=2, reason="Read A | B.\r\nCheck C.\nThen D.")
        result = action_summary.build_summary(runner, [])

        self.assertIn(
            "| review | first | 2 | Read A \\| B. Check C. Then D. |\n"
            "| review | second | 1 | No reason was provided. |",
            result.text,
        )
        self.assertIn("This run did not check who can change the contracts.", result.text)
        self.assertNotIn("No key checks were requested.", result.text)
        self.assertNotIn("openwatch-results", result.text)
        self.assertNotIn("<check>.json", result.text)
        self.assertEqual(result.key_answers, "")
        self.assertEqual(result.source_verdicts, "clean=0 review=2 error=0")
        self.assertTrue(result.enforce_failed)

    def test_vyper_error_uses_plain_words_and_local_output_folder(self) -> None:
        code = "NO_VYPER_FILES_FOUND"
        runner = source_document(("vyper", code, "error"))
        runner["documents"] = "reports/source"
        for errors in ([code], []):
            with self.subTest(errors=errors):
                runner["checks"][0].update(errors=errors, findings=3)
                result = action_summary.build_summary(runner, [])
                self.assertIn("| error | vyper | - | no Vyper files in this folder |", result.text)
                self.assertNotIn(code, result.text)
                self.assertIn("`reports/source/<check>.json`", result.text)
                self.assertNotIn("openwatch-results", result.text)
                self.assertNotIn("openwatch-checks", result.text)
                self.assertEqual(runner["checks"][0]["status"], code)
                self.assertEqual(runner["checks"][0]["findings"], 3)

    def test_missing_source_paragraph_is_invalid(self) -> None:
        runner = source_document(("check", "clean", "clean"))
        del runner["summary"]

        with self.assertRaisesRegex(ValueError, "summary paragraph"):
            action_summary.build_summary(runner, [])

    def test_enforce_decision_for_source_and_key_combinations(self) -> None:
        cases = [
            ("clean", None, False),
            ("clean", "GREEN", False),
            ("clean", "YELLOW", False),
            ("clean", "RED", True),
            ("clean", "GRAY", True),
            ("review", "GREEN", True),
            ("error", "GREEN", False),
        ]
        for verdict, color, expected in cases:
            with self.subTest(verdict=verdict, color=color):
                runner = source_document(("check", verdict.upper(), verdict))
                receipts = [] if color is None else [(Path("receipt.json"), receipt(color, "3"))]
                result = action_summary.build_summary(runner, receipts)
                self.assertEqual(result.enforce_failed, expected)

    def test_error_verdict_fails_only_when_requested(self) -> None:
        runner = source_document(("error-check", "ERROR", "error"))

        default_result = action_summary.build_summary(runner, [])
        strict_result = action_summary.build_summary(runner, [], fail_on_error=True)

        self.assertFalse(default_result.enforce_failed)
        self.assertTrue(strict_result.enforce_failed)
        self.assertIn("Slither was not available", default_result.text)

    def test_command_writes_summary_and_action_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_path = root / "source.json"
            receipt_path = root / "receipt.json"
            summary_path = root / "summary.md"
            output_path = root / "output.txt"
            source_path.write_text(
                json.dumps(source_document(("check", "pass", "clean"))),
                encoding="utf-8",
            )
            receipt_path.write_text(json.dumps(receipt("GREEN", "4")), encoding="utf-8")

            return_code = action_summary.main(
                [
                    "--summary",
                    str(summary_path),
                    "--output",
                    str(output_path),
                    str(source_path),
                    str(receipt_path),
                ]
            )

            self.assertEqual(return_code, 0)
            self.assertIn("# Open Watch results", summary_path.read_text(encoding="utf-8"))
            outputs = output_path.read_text(encoding="utf-8")
            self.assertIn("source_verdicts=clean=1 review=0 error=0", outputs)
            self.assertIn("enforce_failed=false", outputs)
            self.assertIn("results_path=openwatch-source-checks.json", outputs)

    def test_command_accepts_fail_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_path = root / "source.json"
            summary_path = root / "summary.md"
            output_path = root / "output.txt"
            source_path.write_text(
                json.dumps(source_document(("check", "ERROR", "error"))),
                encoding="utf-8",
            )

            return_code = action_summary.main(
                [
                    "--summary",
                    str(summary_path),
                    "--output",
                    str(output_path),
                    "--fail-on-error",
                    str(source_path),
                ]
            )

            self.assertEqual(return_code, 0)
            self.assertIn("enforce_failed=true", output_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
