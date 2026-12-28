from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "check.py"


def write_sol(root: Path, name: str, source: str) -> Path:
    path = root / name
    path.write_text(source, encoding="utf-8")
    return path


def run_detector(path: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(path), "--json", *extra],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def run_detector_raw(path: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(path), *extra],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def report_for(path: Path, *extra: str) -> tuple[subprocess.CompletedProcess[str], dict]:
    proc = run_detector(path, *extra)
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"invalid JSON output\nstdout={proc.stdout}\nstderr={proc.stderr}") from exc
    return proc, report


def statuses(report: dict) -> set[str]:
    found = {item["status"] for item in report["summary"]["statuses"]}
    found.update(item["status"] for item in report["findings"])
    found.update(item["status"] for item in report["errors"])
    return found


class EventStateDivergenceDetectorTests(unittest.TestCase):
    def test_esd_001_state_write_without_emit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = write_sol(
                root,
                "MissingEmit.sol",
                """
                pragma solidity ^0.8.20;
                contract MissingEmit {
                    uint256 public value;
                    function set(uint256 newValue) external {
                        value = newValue;
                    }
                }
                """,
            )
            proc, report = report_for(target)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("ESD-001 STATE_WRITE_WITHOUT_EMIT", statuses(report))
            self.assertEqual(report["findings"][0]["severity"], "MEDIUM")

    def test_esd_002_partial_emit_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = write_sol(
                root,
                "PartialEmit.sol",
                """
                pragma solidity ^0.8.20;
                contract PartialEmit {
                    uint256 public value;
                    event ValueChanged(uint256 value);
                    function set(uint256 newValue, bool ok) external {
                        if (ok) {
                            value = newValue;
                            emit ValueChanged(newValue);
                        } else {
                            value = newValue + 1;
                        }
                    }
                }
                """,
            )
            _proc, report = report_for(target)
            self.assertIn("ESD-002 PARTIAL_EMIT_PATH", statuses(report))
            self.assertTrue(
                any(item["rule_id"] == "ESD-002" and item["severity"] == "HIGH" for item in report["findings"])
            )

    def test_esd_003_emit_parameter_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = write_sol(
                root,
                "Mismatch.sol",
                """
                pragma solidity ^0.8.20;
                contract Mismatch {
                    uint256 public value;
                    event ValueChanged(uint256 value);
                    function set(uint256 newValue) external {
                        uint256 oldValue = value;
                        value = newValue;
                        emit ValueChanged(oldValue);
                    }
                }
                """,
            )
            _proc, report = report_for(target)
            self.assertIn("ESD-003 EMIT_PARAMETER_MISMATCH", statuses(report))
            esd003 = [item for item in report["findings"] if item["rule_id"] == "ESD-003"]
            self.assertEqual(len(esd003), 1)
            self.assertEqual(esd003[0]["severity"], "LOW")
            self.assertEqual(esd003[0]["variables"], ["value"])

    def test_esd_004_emit_before_state_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = write_sol(
                root,
                "EmitBefore.sol",
                """
                pragma solidity ^0.8.20;
                contract EmitBefore {
                    uint256 public value;
                    event ValueChanged(uint256 value);
                    function set(uint256 newValue) external {
                        emit ValueChanged(newValue);
                        value = newValue;
                    }
                }
                """,
            )
            _proc, report = report_for(target)
            self.assertIn("ESD-004 EMIT_BEFORE_STATE_WRITE", statuses(report))

    def test_esd_003_collapses_all_function_variables(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = write_sol(
                Path(tmp),
                "ManyMismatches.sol",
                """
                pragma solidity ^0.8.20;
                contract ManyMismatches {
                    uint256 public first;
                    uint256 public second;
                    event Updated(uint256 timestamp);
                    function update(uint256 one, uint256 two) external {
                        first = one;
                        second = two;
                        emit Updated(block.timestamp);
                    }
                }
                """,
            )
            _proc, report = report_for(target)
            findings = [item for item in report["findings"] if item["rule_id"] == "ESD-003"]
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["severity"], "LOW")
            self.assertEqual(findings[0]["variables"], ["first", "second"])

    def test_negative_control_reports_no_findings_with_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = write_sol(
                root,
                "Good.sol",
                """
                pragma solidity ^0.8.20;
                contract Good {
                    uint256 public value;
                    event ValueChanged(uint256 value);
                    function set(uint256 newValue, bool bump) external {
                        if (bump) {
                            value = newValue + 1;
                            emit ValueChanged(value);
                        } else {
                            value = newValue;
                            emit ValueChanged(newValue);
                        }
                    }
                }
                """,
            )
            proc, report = report_for(target, "--enforce")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(report["summary"]["findings_count"], 0)
            self.assertGreater(report["summary"]["candidate_functions_examined"], 0)
            self.assertIn("NO_FINDINGS", statuses(report))

    def test_empty_scan_is_error_and_exit_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc, report = report_for(Path(tmp))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(report["summary"]["error_count"], 1)
            self.assertIn("NO_SOLIDITY_FILES_FOUND", statuses(report))
            error_status = report["errors"][0]
            self.assertEqual(error_status["severity"], "ERROR")

    def test_scanned_fixture_bytes_are_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = write_sol(
                root,
                "ReadOnly.sol",
                """
                pragma solidity ^0.8.20;
                contract ReadOnly {
                    uint256 public value;
                    event ValueChanged(uint256 value);
                    function set(uint256 newValue) external {
                        value = newValue;
                        emit ValueChanged(newValue);
                    }
                }
                """,
            )
            before = target.read_bytes()
            proc, _report = report_for(target)
            after = target.read_bytes()
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(before, after)

    def test_unparseable_file_is_error_not_clean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = write_sol(
                root,
                "Broken.sol",
                """
                pragma solidity ^0.8.20;
                contract Broken {
                    uint256 public value;
                    function set(uint256 newValue) external {
                        value = newValue;
                """,
            )
            proc, report = report_for(target)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("FILE_UNPARSEABLE", statuses(report))
            self.assertNotIn("NO_FINDINGS", statuses(report))

    def test_human_summary_reprints_byte_identical_block_at_tail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = write_sol(
                root,
                "Human.sol",
                """
                pragma solidity ^0.8.20;
                contract Human {
                    uint256 public value;
                    event ValueChanged(uint256 value);
                    function set(uint256 newValue) external {
                        value = newValue;
                        emit ValueChanged(newValue);
                    }
                }
                """,
            )
            proc = run_detector_raw(target, "--human")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            output = proc.stdout.rstrip("\n")
            first_block = output.split("\n\n", 1)[0]
            last_block = output.rsplit("\n\n", 1)[-1]
            self.assertEqual(first_block, last_block)


if __name__ == "__main__":
    unittest.main()
