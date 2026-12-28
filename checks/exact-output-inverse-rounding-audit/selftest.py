#!/usr/bin/env python3
"""Run the inverse-rounding fixture tests with one result line per test."""

from __future__ import annotations

import sys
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
    suite = unittest.defaultTestLoader.discover(str(CHECK_ROOT / "tests"), pattern="test_*.py")
    result = unittest.TextTestRunner(
        stream=sys.stderr,
        verbosity=0,
        resultclass=CellResult,
    ).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
