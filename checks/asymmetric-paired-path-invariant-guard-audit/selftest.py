#!/usr/bin/env python3
"""Self-test for the asymmetric paired-path guard check."""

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


def positive_cell(filename: str, pair: list[str]) -> None:
    code, report = run(FIXTURES / filename)
    assert code != 0 and report["status"] == "review-needed"
    assert report["schema"] == "openwatch.findings.v1" and len(report["findings"]) == 1
    finding = report["findings"][0]
    assert finding["pair"] == pair and finding["severity"] == "HIGH"
    assert finding["missing_guard"] == "peg/oracle check"


def clean_cell(filename: str) -> None:
    code, report = run(FIXTURES / filename)
    assert code == 0 and report["status"] == "pass" and not report["findings"]


cell("primary shaped pair is reported", lambda: positive_cell("ChiStylePositive.sol", ["mint", "redeem"]))
cell("wrapped asset generalization is reported", lambda: positive_cell("GeneralizationWrappedLSTPositive.sol", ["wrap", "unwrap"]))
cell("shared guard pair is clean", lambda: clean_cell("SharedGuardNegative.sol"))
cell("single external path is clean", lambda: clean_cell("SingleExternalNegative.sol"))


def report_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="paired-report-") as tmp:
        report_path = Path(tmp) / "nested" / "report.json"
        code, stdout_report = run(FIXTURES / "SingleExternalNegative.sol", "--report", str(report_path))
        assert code == 0 and report_path.is_file()
        assert json.loads(report_path.read_text(encoding="utf-8")) == stdout_report


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="paired-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code != 0 and report["status"] == "error"
    assert report["errors"] == [{"error": "no Solidity files found"}]


cell("report path is exact and parent folders are created", report_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
