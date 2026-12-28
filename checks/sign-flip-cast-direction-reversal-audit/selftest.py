#!/usr/bin/env python3
"""Self-test for the sign-flip cast direction reversal check."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from hashlib import sha256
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


def fixture_cell(filename: str, expected: tuple[str, str, str] | None) -> None:
    code, report = run(FIXTURES / filename)
    assert report["schema"] == "openwatch.findings.v1"
    if expected is None:
        assert code == 0 and report["status"] == "pass" and not report["findings"]
        return
    function, cast, sink = expected
    assert code != 0 and report["status"] == "review-needed"
    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    assert finding["function"] == function
    assert finding["cast_expr"] == cast
    assert sink in finding["direction_sink"]
    assert finding["missing_guard"] is True and finding["severity"] == "HIGH"


EXPECTATIONS = {
    "DripsStylePositive.sol": ("give", "int128(uint128Amount)", "reserve -="),
    "GeneralizationPositive.sol": ("settle", "int256(delta)", "if (moved < 0)"),
    "NonDirectionalNegative.sol": None,
    "GuardedNegative.sol": None,
}
for fixture_name, expectation in EXPECTATIONS.items():
    cell(
        f"{fixture_name} detector result",
        lambda name=fixture_name, expected=expectation: fixture_cell(name, expected),
    )


def report_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="sign-flip-report-") as tmp:
        report_path = Path(tmp) / "nested" / "report.json"
        code, stdout_report = run(FIXTURES / "NonDirectionalNegative.sol", "--report", str(report_path))
        assert code == 0 and report_path.is_file()
        assert json.loads(report_path.read_text(encoding="utf-8")) == stdout_report


def readonly_cell() -> None:
    before = sha256(b"".join(path.read_bytes() for path in sorted(FIXTURES.glob("*.sol")))).hexdigest()
    run(FIXTURES)
    after = sha256(b"".join(path.read_bytes() for path in sorted(FIXTURES.glob("*.sol")))).hexdigest()
    assert before == after


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="sign-flip-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code != 0 and report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("report path is exact and parent folders are created", report_cell)
cell("fixture bytes stay unchanged", readonly_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
