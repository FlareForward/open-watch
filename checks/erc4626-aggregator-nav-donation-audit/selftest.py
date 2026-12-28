#!/usr/bin/env python3
"""Exercise the aggregator value check against its two local fixtures."""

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


def expect(name: str, finding: bool) -> None:
    completed, report = run(FIXTURES / name)
    assert completed.returncode == 0, completed.stderr
    assert bool(report["findings"]) is finding, report
    assert report["status"] == ("review-needed" if finding else "pass")


cell("renamed aggregator variant", lambda: expect("renamed-aggregator-variant.sol", True))
cell("non-aggregating control", lambda: expect("non-aggregating-control.sol", False))


def empty_scan() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        completed, report = run(Path(tmp))
    assert completed.returncode != 0
    assert report["status"] == "error"


cell("empty scan is error", empty_scan)
raise SystemExit(1 if FAILURES else 0)
