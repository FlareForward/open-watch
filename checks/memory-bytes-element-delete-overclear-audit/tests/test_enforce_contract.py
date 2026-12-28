from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
VULNERABLE = FIXTURES / "vulnerable_memory_bytes_delete.sol"

SPEC = importlib.util.spec_from_file_location("memory_bytes_check", ROOT / "check.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load check.py")
check = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = check
SPEC.loader.exec_module(check)


def run_main(*args: object) -> tuple[int, str]:
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        return_code = check.main([str(arg) for arg in args])
    return return_code, stdout.getvalue()


class EnforceContractTests(unittest.TestCase):
    def test_vulnerable_fixture_enforce_returns_1(self) -> None:
        return_code, _ = run_main("--enforce", VULNERABLE)
        self.assertEqual(return_code, 1)

    def test_vulnerable_fixture_without_enforce_returns_0(self) -> None:
        return_code, _ = run_main(VULNERABLE)
        self.assertEqual(return_code, 0)

    def test_vulnerable_fixture_preserves_low_medium_severity(self) -> None:
        return_code, output = run_main("--enforce", VULNERABLE)
        self.assertEqual(return_code, 1)
        report = json.loads(output)
        severities = [
            status["severity"]
            for status in report["statuses"]
            if status.get("code") == "MBD-001"
        ]
        self.assertEqual(severities, ["LOW_MEDIUM"])

    def test_safe_fixtures_enforce_return_0(self) -> None:
        safe_fixtures = sorted(FIXTURES.glob("safe_*.sol"))
        self.assertTrue(safe_fixtures, "expected at least one safe_*.sol fixture")
        for fixture in safe_fixtures:
            with self.subTest(fixture=fixture.name):
                return_code, _ = run_main("--enforce", fixture)
                self.assertEqual(return_code, 0)

    def test_nonexistent_path_enforce_returns_1(self) -> None:
        return_code, _ = run_main("--enforce", ROOT / "fixtures" / "missing.sol")
        self.assertEqual(return_code, 1)


if __name__ == "__main__":
    unittest.main()
