#!/usr/bin/env python3
"""Exercise positive, negative, and empty constant-read scans."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


CHECK_ROOT = Path(__file__).resolve().parent
CHECK = CHECK_ROOT / "check.py"
FIXTURES = CHECK_ROOT / "fixtures"


def run(target: Path, *flags: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECK), str(target), *flags],
        cwd=CHECK_ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def cell(label: str, target: Path, finding_count: int, status: str, enforce_code: int) -> bool:
    completed = run(target)
    try:
        report = json.loads(completed.stdout)
        statuses = {item["status"] for item in report["statuses"]}
        ok = (
            completed.returncode == 0
            and report["status_summary"]["finding_count"] == finding_count
            and status in statuses
            and run(target, "--enforce").returncode == enforce_code
        )
    except (KeyError, json.JSONDecodeError):
        ok = False
    print(f"{'PASS' if ok else 'FAIL'} {label}")
    return ok


def main() -> int:
    results = [
        cell(
            "overflowing constant in both contexts",
            FIXTURES / "positive_overflow_both_contexts.sol",
            1,
            "OVERFLOWING_CONSTANT_READ_IN_CHECKED_AND_UNCHECKED_CONTEXTS",
            1,
        ),
        cell(
            "overflowing constant in one context",
            FIXTURES / "negative_overflow_one_context.sol",
            0,
            "NO_FINDINGS",
            0,
        ),
        cell(
            "non-overflowing constant in both contexts",
            FIXTURES / "negative_nonoverflow_both_contexts.sol",
            0,
            "NO_FINDINGS",
            0,
        ),
    ]
    with tempfile.TemporaryDirectory() as temporary:
        results.append(cell("empty scan", Path(temporary), 0, "NO_SOLIDITY_SOURCES", 1))
    with tempfile.TemporaryDirectory() as temporary:
        mixed = Path(temporary)
        (mixed / "Positive.sol").write_bytes(
            (FIXTURES / "positive_overflow_both_contexts.sol").read_bytes()
        )
        (mixed / "Broken.sol").write_text(
            "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
        )
        completed = run(mixed)
        report = json.loads(completed.stdout)
        ok = (
            report["status"] == "review"
            and bool(report["findings"])
            and bool(report["errors"])
        )
        print(f"{'PASS' if ok else 'FAIL'} findings outrank per-file errors")
        results.append(ok)
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
