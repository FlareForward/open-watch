#!/usr/bin/env python3
"""Self-test for the cross-layer canonicalization mismatch check."""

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
EXPECTED = {
    "Safe.sol": 0,
    "Vulnerable.sol": 1,
    "negative_heldout_canonical_reject.sol": 0,
    "negative_local_rejects_ambiguity.sol": 0,
    "positive_heldout_silent_select.sol": 1,
    "positive_local_loop_silent_select.sol": 1,
}
failures = 0


def run(target: Path) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target)],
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


def static_fixture_cell(path: Path, expected: int) -> None:
    source = path.read_text(encoding="utf-8")
    assert "pragma solidity" in source
    assert "contract " in source
    assert source.count("{") == source.count("}")
    if expected:
        assert "abi.decode" in source
        assert ".transfer(" in source
    else:
        assert ".length == 1" in source


def detector_fixture_cell(path: Path, expected: int) -> None:
    code, report = run(path)
    assert code == 0, report
    assert report["schema"] == "openwatch.findings.v1"
    assert report["summary"]["findings"] >= expected if expected else report["summary"]["findings"] == 0
    if expected:
        assert report["status"] == "review-needed"
        assert all(item["line"] > 1 and item["reason"] for item in report["findings"])
    else:
        assert report["status"] == "pass"


for fixture_name, expected_count in EXPECTED.items():
    fixture = FIXTURES / fixture_name
    cell(
        f"{fixture_name} keeps its static compiler and detector patterns",
        lambda path=fixture, count=expected_count: static_fixture_cell(path, count),
    )
    cell(f"{fixture_name} detector result", lambda path=fixture, count=expected_count: detector_fixture_cell(path, count))


def aggregate_cell() -> None:
    code, report = run(FIXTURES)
    assert code == 0
    assert report["summary"]["files_scanned"] == len(EXPECTED)
    assert report["summary"]["findings"] >= 3


cell("aggregate fixture scan preserves positive and negative controls", aggregate_cell)


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="canonical-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code != 0
    assert report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
