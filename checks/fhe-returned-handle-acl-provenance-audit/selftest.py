#!/usr/bin/env python3
"""Self-test for the returned encrypted handle access check."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
FIXTURES = ROOT / "fixtures"
failures = 0


def command(target: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.pop("HOME", None)
    return subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target), *extra],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def run_json(target: Path, *extra: str) -> tuple[int, dict]:
    completed = command(target, *extra)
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


def fixture_cell(filename: str, expected_high: int) -> None:
    code, report = run_json(FIXTURES / filename)
    assert code == 0
    assert report["schema"] == "openwatch.findings.v1"
    assert report["summary"]["HIGH"] == expected_high
    assert report["status"] == ("FINDINGS_PRESENT" if expected_high else "NO_FINDINGS")


for fixture_name, expected in {
    "vulnerable_vesting_release.sol": 1,
    "vulnerable_callback_refund.sol": 1,
    "safe_vesting_release.sol": 0,
    "safe_callback_refund.sol": 0,
    "rename_control_negative.sol": 0,
    "benign_unrelated.sol": 0,
}.items():
    cell(
        f"{fixture_name} has HIGH={expected}",
        lambda name=fixture_name, count=expected: fixture_cell(name, count),
    )


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="fhe-handle-empty-") as tmp:
        code, report = run_json(Path(tmp))
    assert code == 2
    assert report["status"] == "ERRORS_PRESENT"
    assert "NO_SOLIDITY_FILES_FOUND" in {item["code"] for item in report["statuses"]}


def enforce_cell() -> None:
    vulnerable = command(FIXTURES / "vulnerable_vesting_release.sol", "--enforce")
    safe = command(FIXTURES / "safe_vesting_release.sol", "--enforce")
    assert vulnerable.returncode == 1 and safe.returncode == 0


def readonly_cell() -> None:
    paths = sorted(FIXTURES.glob("*.sol"))
    before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
    for path in paths:
        run_json(path)
    after = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
    assert before == after


def summary_cell() -> None:
    completed = command(FIXTURES / "vulnerable_vesting_release.sol", "--human")
    lines = [line for line in completed.stdout.splitlines() if line.startswith("SUMMARY ")]
    assert completed.returncode == 0
    assert len(lines) == 2 and lines[0] == lines[1]


def no_network_cell() -> None:
    source = CHECK.read_text(encoding="utf-8")
    for token in ("socket", "urllib", "requests", "http.client", "ftplib"):
        assert token not in source


cell("empty target is an error", empty_cell)
cell("enforcement distinguishes vulnerable and safe fixtures", enforce_cell)
cell("fixture bytes remain unchanged", readonly_cell)
cell("human summary is repeated byte-identically", summary_cell)
cell("source has no network-capable import", no_network_cell)
raise SystemExit(1 if failures else 0)
