from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "check.py"
FIXTURES = ROOT / "fixtures"


def run_detector(*args: object) -> tuple[subprocess.CompletedProcess[str], dict]:
    cmd = [sys.executable, str(CHECK), *(str(arg) for arg in args)]
    proc = subprocess.run(cmd, cwd="/", text=True, capture_output=True)
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"detector did not emit JSON\nstdout={proc.stdout}\nstderr={proc.stderr}"
        ) from exc
    return proc, report


def status_codes(report: dict) -> set[str]:
    return {status["code"] for status in report["statuses"]}


def statuses_named(report: dict) -> bool:
    return all(status.get("code") and status.get("name") for status in report["statuses"])


def tree_sha(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(path.relative_to(root).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


class DetectTests(unittest.TestCase):
    def assert_clean_fixture(self, fixture_name: str) -> dict:
        proc, report = run_detector(FIXTURES / fixture_name)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(statuses_named(report))
        self.assertIn("SOLIDITY_FILES_SCANNED", status_codes(report))
        self.assertEqual(report["finding_count"], 0)
        self.assertEqual(report["unresolved_count"], 0)
        self.assertEqual(report["overall_status"], "CLEAN")
        self.assertNotIn("MBD-001", status_codes(report))
        self.assertNotIn("MBD-002", status_codes(report))
        return report

    def test_positive_memory_bytes_element_delete_fires(self) -> None:
        proc, report = run_detector(FIXTURES / "vulnerable_memory_bytes_delete.sol")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(statuses_named(report))
        self.assertIn("SOLIDITY_FILES_SCANNED", status_codes(report))
        self.assertIn("MBD-001", status_codes(report))
        self.assertEqual(report["finding_count"], 1)
        self.assertEqual(report["overall_status"], "FINDINGS_PRESENT")
        finding = next(status for status in report["statuses"] if status["code"] == "MBD-001")
        self.assertEqual(finding["name"], "MEMORY_BYTES_ELEMENT_DELETE")
        self.assertEqual(finding["severity"], "LOW_MEDIUM")
        self.assertEqual(finding["base"], "b")

    def test_storage_bytes_element_delete_stays_clean(self) -> None:
        self.assert_clean_fixture("safe_storage_bytes_delete.sol")

    def test_bytes32_index_delete_stays_clean(self) -> None:
        self.assert_clean_fixture("safe_bytes32_index_delete.sol")

    def test_whole_array_delete_stays_clean(self) -> None:
        self.assert_clean_fixture("safe_whole_array_delete.sol")

    def test_pragma_0837_reports_info_not_finding(self) -> None:
        proc, report = run_detector(FIXTURES / "safe_pragma_0837.sol")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(statuses_named(report))
        codes = status_codes(report)
        self.assertIn("MBD-003", codes)
        self.assertNotIn("MBD-001", codes)
        self.assertEqual(report["finding_count"], 0)
        self.assertEqual(report["unresolved_count"], 0)
        self.assertNotIn("HIGH", {status["severity"] for status in report["statuses"]})

    def test_pragma_upper_bound_does_not_mask_vulnerable_floor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sol = Path(tmp) / "Range.sol"
            sol.write_text(
                "pragma solidity >=0.8.20 <0.9.0;\n"
                "contract Range {\n"
                "    function clear(uint256 i) external pure {\n"
                "        bytes memory b;\n"
                "        b = new bytes(64);\n"
                "        delete b[i];\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            proc, report = run_detector(sol)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("MBD-001", status_codes(report))
        self.assertNotIn("MBD-003", status_codes(report))

    def test_empty_scan_is_named_error_not_clean_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc, report = run_detector(tmp)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(statuses_named(report))
        self.assertIn("NO_SOLIDITY_FILES_FOUND", status_codes(report))
        self.assertEqual(report["overall_status"], "ERROR")
        self.assertEqual(report["files_scanned"], 0)
        self.assertNotEqual(report["overall_status"], "CLEAN")

    def test_enforce_exit_codes(self) -> None:
        ok_proc, ok_report = run_detector("--enforce", FIXTURES / "safe_storage_bytes_delete.sol")
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        self.assertEqual(ok_report["overall_status"], "CLEAN")

        positive_proc, positive_report = run_detector(
            "--enforce", FIXTURES / "vulnerable_memory_bytes_delete.sol"
        )
        self.assertEqual(positive_proc.returncode, 1, positive_proc.stderr)  # Finding-class status must exit non-zero under --enforce, corrected 2026-09-28.
        self.assertEqual(positive_report["overall_status"], "FINDINGS_PRESENT")
        self.assertNotIn("HIGH", {status["severity"] for status in positive_report["statuses"]})

        with tempfile.TemporaryDirectory() as tmp:
            error_proc, error_report = run_detector("--enforce", tmp)
        self.assertEqual(error_proc.returncode, 1)
        self.assertEqual(error_report["overall_status"], "ERROR")
        self.assertIn("NO_SOLIDITY_FILES_FOUND", status_codes(error_report))

    def test_unresolved_candidate_is_separate_from_finding_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sol = Path(tmp) / "Unresolved.sol"
            sol.write_text(
                "pragma solidity ^0.8.20;\n"
                "contract Unresolved {\n"
                "    function clear(uint256 i) external pure {\n"
                "        delete payload[i];\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            proc, report = run_detector(sol)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("MBD-002", status_codes(report))
        self.assertEqual(report["finding_count"], 0)
        self.assertEqual(report["unresolved_count"], 1)
        self.assertEqual(report["overall_status"], "REVIEW_REQUIRED")

    def test_detector_does_not_modify_scanned_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scanned = Path(tmp) / "scan"
            shutil.copytree(FIXTURES, scanned)
            before = tree_sha(scanned)
            proc, report = run_detector(scanned)
            after = tree_sha(scanned)

        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(statuses_named(report))
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
