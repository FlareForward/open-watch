#!/usr/bin/env python3
"""Self-test for the direct-call reachability check."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
TEST = ROOT / "tests" / "test_detect.py"
failures = 0


def cell(name: str, assertion: Callable[[], None]) -> None:
    global failures
    try:
        assertion()
    except (AssertionError, OSError, ValueError) as exc:
        failures += 1
        print(f"FAIL: {name}: {exc}")
    else:
        print(f"PASS: {name}")


def unit_suite_cell() -> None:
    completed = subprocess.run(
        [sys.executable, "-B", str(TEST)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="delegatecall-empty-") as tmp:
        completed = subprocess.run(
            [sys.executable, "-B", str(CHECK), tmp, "--json", "--enforce"],
            capture_output=True,
            text=True,
            check=False,
        )
    report = json.loads(completed.stdout)
    assert completed.returncode != 0
    assert report["status"] == "NO_SOLIDITY_FILES_FOUND"
    assert report["schema"] == "openwatch.findings.v1"


def default_json_cell() -> None:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(ROOT / "fixtures")],
        capture_output=True,
        text=True,
        check=False,
    )
    report = json.loads(completed.stdout)
    assert report["schema"] == "openwatch.findings.v1"
    assert isinstance(report["findings"], list)
    assert isinstance(report["cleared"], list)
    assert all(item.get("why") and "verdict" not in item for item in report["cleared"])


cell("shaped fixture unit suite", unit_suite_cell)
cell("empty target is an error", empty_cell)
cell("JSON is the default output", default_json_cell)
raise SystemExit(1 if failures else 0)
