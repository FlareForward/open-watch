import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DETECT = ROOT / "check.py"
SYNTH = ROOT / "fixtures" / "synthetic"


def run_detector(*args, expect_code=0):
    proc = subprocess.run(
        [sys.executable, str(DETECT), *map(str, args)],
        cwd=str(ROOT),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != expect_code:
        raise AssertionError(
            f"expected exit {expect_code}, got {proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def run_json(*args):
    return json.loads(run_detector("--json", *args).stdout)


class DetectorTests(unittest.TestCase):
    def test_synthetic_positive_reports_one_high(self):
        result = run_json(SYNTH / "src" / "positive_asymmetry.sol")
        self.assertEqual(result["status"], "review")
        self.assertEqual(result["summary"]["findings"], 1)
        self.assertEqual(result["findings"][0]["severity"], "HIGH")

    def test_width_bounded_struct_operand_is_excluded(self):
        result = run_json(SYNTH / "src" / "bounded_struct_field.sol")
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["summary"]["findings"], 0)

    def test_address_conversion_idiom_is_excluded(self):
        result = run_json(SYNTH / "src" / "address_conversion_idiom.sol")
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["summary"]["findings"], 0)

    def test_solidity_08_raw_casts_are_still_checked(self):
        result = run_json(SYNTH / "src" / "solidity_08_asymmetry.sol")
        self.assertEqual(result["status"], "review")
        self.assertEqual(result["summary"]["findings"], 1)
        self.assertEqual(result["summary"]["high_or_critical_findings"], 1)

    def test_excluded_path_segments_are_counted(self):
        result = run_json(
            SYNTH / "test" / "excluded_test.sol",
            SYNTH / "tests" / "excluded_tests.sol",
            SYNTH / "mock" / "excluded_mock.sol",
            SYNTH / "mocks" / "excluded_mocks.sol",
            SYNTH / "script" / "excluded_script.sol",
        )
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["scan_status"], "NO_SOLIDITY_FILES_FOUND")
        self.assertEqual(result["summary"]["scanned_files"], 0)
        self.assertEqual(result["summary"]["excluded_files"], 5)
        self.assertEqual(result["summary"]["findings"], 0)

    def test_named_no_solidity_status_is_not_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run_json(tmp)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["scan_status"], "NO_SOLIDITY_FILES_FOUND")
        self.assertEqual(result["summary"]["findings"], 0)

    def test_unparseable_status_is_distinct(self):
        result = run_json(SYNTH / "src" / "unparseable_broken.sol")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["scan_status"], "UNPARSEABLE")
        self.assertEqual(result["summary"]["unparseable_files"], 1)
        self.assertEqual(result["summary"]["findings"], 0)

    def test_human_mode_and_enforce_exit_codes(self):
        human = run_detector("--human", SYNTH / "src" / "positive_asymmetry.sol").stdout
        self.assertIn("schema: openwatch.findings.v1", human)
        self.assertIn("[HIGH]", human)
        run_detector("--enforce", SYNTH / "src" / "positive_asymmetry.sol", expect_code=1)
        run_detector("--enforce", SYNTH / "src" / "bounded_struct_field.sol", expect_code=0)

    def test_json_schema_field_is_present(self):
        result = run_json(SYNTH / "src" / "positive_asymmetry.sol")
        self.assertEqual(result["schema"], "openwatch.findings.v1")

    def test_static_readonly_and_no_target_constants(self):
        source = DETECT.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\b(?:socket|requests?|urllib|http\.client|ftplib|smtplib)\b", source))
        self.assertNotIn("open(", source)
        self.assertNotIn("write_text", source)
        self.assertNotIn("write_bytes", source)
        self.assertIsNone(re.search(r"absBalance|balance\.abs\(\)|line\s+49|line\s+56|line\s+80|line\s+87", source))


if __name__ == "__main__":
    unittest.main()
