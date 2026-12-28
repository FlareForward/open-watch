#!/usr/bin/env python3
"""Exercise hybrid ledger rules against the local source fixtures."""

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
    assert completed.returncode == 0, completed.stderr
    assert bool(report["findings"]) is finding, report
    assert report["status"] == ("review-needed" if finding else "pass")
    assert not report["errors"], report
    for item in report["findings"]:
        assert item["line"] > 1
        assert item["reason"] and item["notes"]


for fixture, expected in (
    ("Safe.sol", False),
    ("Vulnerable.sol", True),
    ("negative_heldout_hybrid.sol", False),
    ("positive_heldout_hybrid.sol", True),
    ("negative_reconciled_hybrid.sol", False),
    ("positive_generalized_desync.sol", True),
    ("InterfaceOnlyImport.sol", False),
):
    cell(fixture, lambda fixture=fixture, expected=expected: expect(fixture, expected))


def read_only() -> None:
    before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in FIXTURES.glob("*.sol")}
    run(FIXTURES)
    after = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in FIXTURES.glob("*.sol")}
    assert before == after


cell("fixtures remain unchanged", read_only)


def empty_scan() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        completed, report = run(Path(tmp))
    assert completed.returncode != 0
    assert report["status"] == "error"


cell("empty scan is error", empty_scan)


def mixed_findings_and_error() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        mixed = Path(tmp)
        (mixed / "Positive.sol").write_bytes((FIXTURES / "Vulnerable.sol").read_bytes())
        (mixed / "Broken.sol").write_text(
            "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
        )
        _, report = run(mixed)
    assert report["status"] == "review-needed"
    assert report["findings"] and report["errors"]
    assert "Broken.sol" in json.dumps(report["errors"])


cell("findings outrank per-file errors", mixed_findings_and_error)
raise SystemExit(1 if FAILURES else 0)
