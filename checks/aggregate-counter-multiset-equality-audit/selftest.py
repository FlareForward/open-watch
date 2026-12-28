#!/usr/bin/env python3
"""Self-test for the aggregate counter multiset equality check."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
FIXTURES = ROOT / "fixtures"
failures = 0


def run(target: Path, *extra: str) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target), *extra],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.returncode, json.loads(completed.stdout)


def cell(name: str, assertion: Callable[[], None]) -> None:
    global failures
    try:
        assertion()
    except (AssertionError, OSError, ValueError) as exc:
        failures += 1
        print(f"FAIL: {name}: {exc}")
    else:
        print(f"PASS: {name}")


def fixture_cell(filename: str, expected_high: bool) -> None:
    code, report = run(FIXTURES / filename)
    high = [item for item in report["findings"] if item["severity"] == "HIGH"]
    assert code == 0 and report["schema"] == "openwatch.findings.v1"
    assert bool(high) is expected_high
    assert report["status"] == ("review-needed" if expected_high else "pass")


EXPECTATIONS = {
    "VulnerablePrimary.sol": True,
    "VulnerableVoucherGeneralization.sol": True,
    "ControlA_PerElementMappingCounter.sol": False,
    "ControlB_SortedUniqueness.sol": False,
    "ControlC_SeenVisitedDuplicateGuard.sol": False,
    "ControlD_ValueSumConservation.sol": False,
    "ControlE_SingleLoopAccumulator.sol": False,
}
for fixture_name, expected in EXPECTATIONS.items():
    cell(
        f"{fixture_name} detector result",
        lambda name=fixture_name, high=expected: fixture_cell(name, high),
    )


def enforce_cell() -> None:
    positive_code, _ = run(FIXTURES / "VulnerablePrimary.sol", "--enforce")
    control_code, _ = run(FIXTURES / "ControlD_ValueSumConservation.sol", "--enforce")
    assert positive_code == 1 and control_code == 0


def report_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="aggregate-report-") as tmp:
        report_path = Path(tmp) / "nested" / "report.json"
        code, stdout_report = run(FIXTURES / "ControlD_ValueSumConservation.sol", "--report", str(report_path))
        assert code == 0 and report_path.is_file()
        assert json.loads(report_path.read_text(encoding="utf-8")) == stdout_report


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="aggregate-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code == 2 and report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("enforce blocks only a high finding", enforce_cell)
cell("report path is exact and parent folders are created", report_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
