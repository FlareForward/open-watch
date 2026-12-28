#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
ROOT_DIR = SCRIPT_DIR.parent
DETECTOR = ROOT_DIR / "check.py"
FIXTURES = ROOT_DIR / "fixtures"


class DetectHarness(unittest.TestCase):
    maxDiff = None

    def run_detector(self, target: Path, *extra: str) -> tuple[subprocess.CompletedProcess[str], dict]:
        proc = subprocess.run(
            [sys.executable, str(DETECTOR), str(target), "--json", *extra],
            cwd=str(ROOT_DIR),
            text=True,
            capture_output=True,
            check=False,
        )
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            self.fail(f"detector did not emit JSON: {exc}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        return proc, data

    def direct_findings(self, data: dict) -> list[dict]:
        return [f for f in data["findings"] if f["rule_id"] == "DOA-001"]

    def guard_infos(self, data: dict) -> list[dict]:
        return [f for f in data["cleared"] if f["rule_id"] == "DOA-002"]

    def high_or_critical(self, data: dict) -> list[dict]:
        return [f for f in data["findings"] if f["severity"] in {"HIGH", "CRITICAL"}]

    def test_geb_proxy_actions_shape_fires_critical_per_function(self) -> None:
        proc, data = self.run_detector(FIXTURES / "geb_proxy_actions_shape.sol")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        findings = self.direct_findings(data)
        self.assertEqual(1, len(findings), data)
        finding = findings[0]
        self.assertEqual("CRITICAL", finding["severity"])
        self.assertEqual("GebProxyActions", finding["contract"])
        self.assertEqual("quitSystem", finding["function"])
        self.assertTrue(any(call["method"] == "quitSystem" for call in finding["external_calls"]))
        self.assertFalse(any(f.get("function") == "freeETH" for f in findings))
        self.assertEqual("FINDINGS_PRESENT", data["status"])

    def test_library_declarations_are_not_eligible(self) -> None:
        _proc, data = self.run_detector(FIXTURES / "library_exclusion.sol")
        self.assertEqual([], self.high_or_critical(data), data)
        self.assertEqual("SOURCES_CHECKED", data["status"])

    def test_openzeppelin_uups_base_guard_suppresses(self) -> None:
        _proc, data = self.run_detector(FIXTURES / "uups_inherited_guard_exclusion.sol")
        self.assertEqual([], self.high_or_critical(data), data)
        infos = self.guard_infos(data)
        self.assertEqual(1, len(infos), data)
        self.assertNotIn("verdict", infos[0])
        self.assertTrue(infos[0]["why"])
        self.assertIn("UUPSUpgradeable", " ".join(infos[0]["guard_signals"]))
        self.assertEqual("SOURCES_CHECKED", data["status"])

    def test_explicit_principal_parameter_suppresses(self) -> None:
        _proc, data = self.run_detector(FIXTURES / "explicit_principal_exclusion.sol")
        self.assertEqual([], self.high_or_critical(data), data)
        self.assertEqual([], self.direct_findings(data), data)
        self.assertEqual("SOURCES_CHECKED", data["status"])

    def test_base_contract_guard_is_visible_info_suppression(self) -> None:
        _proc, data = self.run_detector(FIXTURES / "base_guard_visible_suppression.sol")
        self.assertEqual([], self.high_or_critical(data), data)
        infos = self.guard_infos(data)
        self.assertEqual(1, len(infos), data)
        self.assertNotIn("verdict", infos[0])
        self.assertTrue(infos[0]["why"])
        self.assertEqual("allowSAFE", infos[0]["function"])
        self.assertTrue(any("base contract ProxyGuardBase" in signal for signal in infos[0]["guard_signals"]))
        self.assertEqual("SOURCES_CHECKED", data["status"])

    def test_no_solidity_files_found_is_error_and_enforce_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc, data = self.run_detector(Path(tmp), "--enforce")
        self.assertEqual(1, proc.returncode, proc.stderr)
        self.assertEqual("NO_SOLIDITY_FILES_FOUND", data["status"])
        self.assertEqual(1, data["finding_count"])
        self.assertEqual(1, data["error_count"])
        self.assertTrue(any(f["rule_id"] == "NO_SOLIDITY_FILES_FOUND" for f in data["findings"]))

    @unittest.skipIf(os.environ.get("DOA_MUTATION_CHILD") == "1", "avoid recursive mutation proof")
    def test_mutation_proof_guard_detection_defeat_goes_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copied_root = Path(tmp) / ROOT_DIR.name
            shutil.copytree(ROOT_DIR, copied_root, ignore=shutil.ignore_patterns("__pycache__"))
            copied_detector = copied_root / "check.py"
            detector_text = copied_detector.read_text(encoding="utf-8")
            mutated = detector_text.replace("GUARD_DETECTION_ENABLED = True", "GUARD_DETECTION_ENABLED = False", 1)
            self.assertNotEqual(detector_text, mutated, "guard-detection mutation hook was not found")
            copied_detector.write_text(mutated, encoding="utf-8")
            env = os.environ.copy()
            env["DOA_MUTATION_CHILD"] = "1"
            proc = subprocess.run(
                [sys.executable, str(copied_root / "tests" / "test_detect.py")],
                cwd=str(copied_root),
                text=True,
                capture_output=True,
                env=env,
                check=False,
            )
        self.assertNotEqual(
            0,
            proc.returncode,
            "mutated detector unexpectedly passed copied tests\nstdout:\n"
            + proc.stdout
            + "\nstderr:\n"
            + proc.stderr,
        )
        self.assertIn("FAILED", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
