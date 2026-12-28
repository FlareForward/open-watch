#!/usr/bin/env python3
"""Self-test for the replay-key field binding check."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
FIXTURES = ROOT / "tests" / "fixtures"
failures = 0


def run(target: Path, check: Path = CHECK) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(check), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.returncode, json.loads(completed.stdout)


def cell(name: str, assertion: Callable[[], None]) -> None:
    global failures
    try:
        assertion()
    except (AssertionError, OSError, ValueError) as exc:
        failures += 1
        print(f"FAIL: {name}: {exc}")
    else:
        print(f"PASS: {name}")


def fixture_population_cell() -> None:
    code, report = run(FIXTURES)
    expected_high = {"EpochGatedRelay.sol", "ReceiptRelay.sol", "SignedWithdrawal.sol"}
    expected_clean = {"AllowlistOnlyKey.sol", "CallerScopedNullifier.sol", "LeafKeyedRelay.sol"}
    finding_names = {Path(item["file"]).name for item in report["findings"]}
    assert code == 0 and report["schema"] == "openwatch.findings.v1"
    assert report["summary"]["files_scanned"] == len(expected_high | expected_clean)
    assert finding_names == expected_high
    assert all(item["severity"] == "HIGH" for item in report["findings"])


def mutation_cell() -> None:
    source = CHECK.read_text(encoding="utf-8")
    needle = "if is_allowlisted_operand(token, state_vars):"
    assert source.count(needle) == 1
    with tempfile.TemporaryDirectory(prefix="replay-key-mutation-") as tmp:
        mutated = Path(tmp) / "check.py"
        mutated.write_text(source.replace(needle, "if False:", 1), encoding="utf-8")
        code, report = run(FIXTURES / "AllowlistOnlyKey.sol", mutated)
    assert code == 0
    assert any(Path(item["file"]).name == "AllowlistOnlyKey.sol" for item in report["findings"])


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="replay-key-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code == 2 and report["status"] == "error"
    assert report["errors"][0]["error"] == "no Solidity files found"


cell("declared positive and negative fixtures", fixture_population_cell)
cell("allowlist mutation makes the control fail", mutation_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
