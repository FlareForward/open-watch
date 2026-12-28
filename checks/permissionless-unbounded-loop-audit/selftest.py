#!/usr/bin/env python3
"""Self-test for the permissionless unbounded loop check."""

from __future__ import annotations

import hashlib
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


def run(target: Path) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.returncode, json.loads(completed.stdout)


def run_human(target: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target), "--human"],
        capture_output=True,
        text=True,
        check=False,
    )


def cell(name: str, assertion: Callable[[], None]) -> None:
    global failures
    try:
        assertion()
    except (AssertionError, OSError, ValueError) as exc:
        failures += 1
        print(f"FAIL: {name}: {exc}")
    else:
        print(f"PASS: {name}")


def positive_cell(path: Path) -> None:
    code, report = run(path)
    assert code == 1
    assert report["schema"] == "openwatch.findings.v1"
    assert report["status"] == "FINDINGS_PRESENT"
    assert report["findings"]
    for finding in report["findings"]:
        assert finding["review_required"] is True


def safe_cell(path: Path) -> None:
    code, report = run(path)
    assert code == 0
    assert report["status"] == "NO_FINDINGS"
    assert not report["findings"]


for path in sorted((FIXTURES / "vulnerable").glob("*.sol")):
    cell(f"{path.name} produces a finding", lambda target=path: positive_cell(target))
for path in sorted((FIXTURES / "safe").glob("*.sol")):
    cell(f"{path.name} is clean", lambda target=path: safe_cell(target))


def readonly_cell() -> None:
    paths = sorted(FIXTURES.rglob("*.sol"))
    before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
    run(FIXTURES)
    after = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
    assert before == after


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="unbounded-loop-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code == 2
    assert report["status"] == "ERRORS_PRESENT"
    assert report["errors"] == ["no Solidity files found"]


def human_cell() -> None:
    completed = run_human(FIXTURES / "vulnerable" / "UnboundedQueueFund.sol")
    assert completed.returncode == 1
    assert "[MEDIUM]" in completed.stdout


cell("fixture bytes remain unchanged", readonly_cell)
cell("empty target is an error", empty_cell)
cell("human output remains available", human_cell)
raise SystemExit(1 if failures else 0)
