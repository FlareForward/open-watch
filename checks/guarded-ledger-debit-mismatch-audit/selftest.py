#!/usr/bin/env python3
"""Exercise guarded ledger debit rules against local fixtures."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"
FIXTURES = HERE / "tests" / "fixtures"
FAILURES = 0


def run(path: Path) -> tuple[subprocess.CompletedProcess[str], dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(path)], capture_output=True, text=True, check=False
    )
    return completed, json.loads(completed.stdout)


def cell(name: str, test: object) -> None:
    global FAILURES
    try:
        test()
    except Exception as exc:
        FAILURES += 1
        print(f"FAIL {name}: {exc}")
    else:
        print(f"PASS {name}")


def expect(name: str, high: bool) -> None:
    _completed, report = run(FIXTURES / name)
    highs = [item for item in report["findings"] if item["severity"] == "HIGH"]
    assert bool(highs) is high, report
    assert report["summary"]["files_scanned"] == 1


cell("VestingDelegator.sol high", lambda: expect("VestingDelegator.sol", True))
cell("MirroredVault.sol high", lambda: expect("MirroredVault.sol", True))
cell("SameLedgerDebit.sol clean", lambda: expect("SameLedgerDebit.sol", False))
cell("CheckedDualLedger.sol clean", lambda: expect("CheckedDualLedger.sol", False))


def empty_scan() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        completed, report = run(Path(tmp))
    assert completed.returncode != 0
    assert report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("empty scan is error", empty_scan)
raise SystemExit(1 if FAILURES else 0)
