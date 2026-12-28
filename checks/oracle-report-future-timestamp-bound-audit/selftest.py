#!/usr/bin/env python3
"""Self-test for the future timestamp bound check."""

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


def positive_cell(filename: str, function: str, field: str) -> None:
    code, report = run(FIXTURES / filename)
    assert code in {0, 1} and report["status"] == "review-needed"
    assert report["schema"] == "openwatch.findings.v1" and len(report["findings"]) == 1
    finding = report["findings"][0]
    assert finding["consumer_fn"] == function and finding["time_field"] == field
    assert finding["has_floor"] is True
    assert finding["has_upper_bound"] is False and finding["has_monotonic"] is False


def clean_cell(filename: str) -> None:
    code, report = run(FIXTURES / filename)
    assert code == 0 and report["status"] == "pass" and not report["findings"]


cell("primary shaped positive is reported", lambda: positive_cell("OstiumStylePositive.sol", "settle", "report.timestamp"))
cell("publish-time generalization is reported", lambda: positive_cell("GeneralizationPublishTimePositive.sol", "pushSpot", "quote.publishTime"))
cell("mark-field generalization is reported", lambda: positive_cell("MarkFieldRecallPositive.sol", "settlePosition", "report.publishTime"))
cell("both timestamp bounds are clean", lambda: clean_cell("BothBoundsNegative.sol"))
cell("unused time field is clean", lambda: clean_cell("UnusedTimeFieldNegative.sol"))


def report_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="oracle-report-") as tmp:
        report_path = Path(tmp) / "nested" / "report.json"
        code, stdout_report = run(FIXTURES / "UnusedTimeFieldNegative.sol", "--report", str(report_path))
        assert code == 0 and report_path.is_file()
        assert json.loads(report_path.read_text(encoding="utf-8")) == stdout_report


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="oracle-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code != 0 and report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("report path is exact and parent folders are created", report_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
