#!/usr/bin/env python3
"""Exercise component decommissioning rules against local fixtures."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"
FIXTURES = HERE / "fixtures"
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


def expect(name: str, count: int) -> None:
    completed, report = run(FIXTURES / name)
    assert len(report["findings"]) == count, report
    assert report["status"] == ("review-needed" if count else "pass")
    assert completed.returncode == (2 if count else 0)


for fixture, count in (
    ("AssetsUnderManagementPositive.sol", 1),
    ("CurrentValuationPositive.sol", 1),
    ("DisabledFlagPreviewPositive.sol", 1),
    ("ExternalSummationNoGateNegative.sol", 0),
    ("ExternalValueNotAccumulatedNegative.sol", 0),
    ("GateCheckedInPricingNegative.sol", 0),
    ("GeneralizedVenueSleevePositive.sol", 1),
    ("InternalPrincipalAccountingNegative.sol", 0),
    ("NavOfPositive.sol", 1),
    ("OffboardedLiveBalancePositive.sol", 1),
    ("PositionWorthPositive.sol", 1),
    ("TemporaryThrottleMonitoredNegative.sol", 0),
    ("WithdrawalRegistryOnlyNegative.sol", 0),
):
    cell(fixture, lambda fixture=fixture, count=count: expect(fixture, count))


def empty_scan() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        completed, report = run(Path(tmp))
    assert completed.returncode != 0
    assert report["status"] == "error"


cell("empty scan is error", empty_scan)
raise SystemExit(1 if FAILURES else 0)
