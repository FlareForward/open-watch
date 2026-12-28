#!/usr/bin/env python3
"""Run the fix fingerprint check's unit tests with one result per test."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path


HERE = Path(__file__).resolve().parent


def error_text(err: tuple[type[BaseException], BaseException, object]) -> str:
    return f"{err[0].__name__}: {str(err[1]).replace(chr(10), ' ')}"


class CellResult(unittest.TestResult):
    def addSuccess(self, test: unittest.case.TestCase) -> None:
        super().addSuccess(test)
        print(f"PASS {test.id()}")

    def addFailure(self, test: unittest.case.TestCase, err: tuple) -> None:
        super().addFailure(test, err)
        print(f"FAIL {test.id()}: {error_text(err)}")

    def addError(self, test: unittest.case.TestCase, err: tuple) -> None:
        super().addError(test, err)
        print(f"FAIL {test.id()}: {error_text(err)}")

    def addSubTest(self, test: unittest.case.TestCase, subtest: unittest.case.TestCase, err: tuple | None) -> None:
        super().addSubTest(test, subtest, err)
        if err is not None:
            print(f"FAIL {subtest.id()}: {error_text(err)}")


def main() -> int:
    sys.dont_write_bytecode = True
    suite = unittest.defaultTestLoader.discover(
        str(HERE), pattern="test_audit.py", top_level_dir=str(HERE)
    )
    result = CellResult()
    suite.run(result)
    if not result.wasSuccessful():
        print(f"SELFTEST FAIL ({len(result.failures) + len(result.errors)} failed)")
        return 1
    print(f"SELFTEST PASS ({result.testsRun} cells)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
