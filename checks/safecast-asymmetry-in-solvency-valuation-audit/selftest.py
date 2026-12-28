#!/usr/bin/env python3
"""Run every synthetic SafeCast detector test."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECK_ROOT = Path(__file__).resolve().parent


class CellResult(unittest.TextTestResult):
    def addSuccess(self, test: unittest.case.TestCase) -> None:
        super().addSuccess(test)
        print(f"PASS {test.id()}")

    def addFailure(self, test: unittest.case.TestCase, err: tuple) -> None:
        super().addFailure(test, err)
        print(f"FAIL {test.id()}")

    def addError(self, test: unittest.case.TestCase, err: tuple) -> None:
        super().addError(test, err)
        print(f"FAIL {test.id()}")


def main() -> int:
    with tempfile.TemporaryDirectory() as temporary:
        mixed = Path(temporary)
        (mixed / "Positive.sol").write_bytes(
            (CHECK_ROOT / "fixtures" / "synthetic" / "src" / "positive_asymmetry.sol").read_bytes()
        )
        (mixed / "Broken.sol").write_text(
            "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
        )
        completed = subprocess.run(
            [sys.executable, "-B", str(CHECK_ROOT / "check.py"), str(mixed)],
            capture_output=True,
            text=True,
            check=False,
        )
        report = json.loads(completed.stdout)
        assert report["status"] == "review"
        assert report["findings"] and report["errors"]
        assert "Broken.sol" in json.dumps(report["unparseable"])
        print("PASS findings outrank per-file errors")

    suite = unittest.defaultTestLoader.discover(str(CHECK_ROOT / "tests"), pattern="test_*.py")
    result = unittest.TextTestRunner(
        stream=sys.stderr,
        verbosity=0,
        resultclass=CellResult,
    ).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
