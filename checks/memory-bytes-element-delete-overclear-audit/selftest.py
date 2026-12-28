#!/usr/bin/env python3
"""Run the memory bytes check's unit tests with one result per test."""

from __future__ import annotations

import importlib.util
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
    spec = importlib.util.spec_from_file_location("memory_bytes_check", HERE / "check.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load check.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    report = module.scan([str(HERE / "fixtures" / "vulnerable_memory_bytes_delete.sol")])
    assert report["status"] == report["overall_status"] == "FINDINGS_PRESENT"
    print("PASS top-level status aliases agree")

    suite = unittest.defaultTestLoader.discover(
        str(HERE / "tests"), pattern="test_*.py", top_level_dir=str(HERE / "tests")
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
