#!/usr/bin/env python3
"""Exercise the basket remint check against its local fixtures."""

from __future__ import annotations

import hashlib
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
    findings = [item for item in report["findings"] if item.get("severity") in {"HIGH", "CRITICAL"}]
    assert completed.returncode == 0, completed.stderr
    assert bool(findings) is finding, report
    assert report["schema"] == "openwatch.findings.v1"


for fixture, expected in (
    ("Vulnerable.sol", True),
    ("Safe.sol", False),
    ("Generalization.sol", True),
    ("GeneralizationSubscribe.sol", True),
    ("PlainERC20.sol", False),
    ("BenignUnrelatedMint.sol", False),
):
    cell(fixture, lambda fixture=fixture, expected=expected: expect(fixture, expected))


def empty_scan() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        completed, report = run(Path(tmp))
    assert completed.returncode != 0
    assert report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("empty scan is error", empty_scan)


def read_only() -> None:
    before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in FIXTURES.glob("*.sol")}
    run(FIXTURES)
    after = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in FIXTURES.glob("*.sol")}
    assert before == after


cell("fixtures remain unchanged", read_only)
raise SystemExit(1 if FAILURES else 0)
