#!/usr/bin/env python3
"""Self-test for the proof-success custody binding check."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
VULNERABLE = ROOT / "references" / "vulnerable-escape-hatch.sol"
BOUND = ROOT / "references" / "positive-recipient-binding.sol"
failures = 0


def invoke(*arguments: str) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), *arguments],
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


def vulnerable_cell() -> None:
    code, report = invoke(str(VULNERABLE))
    assert code == 2
    assert report["schema"] == "openwatch.findings.v1"
    assert report["status"] == "FAIL"
    assert report["gate_blocking"] and report["finding_count"] >= 1


def bound_cell() -> None:
    code, report = invoke(str(BOUND))
    assert code == 0
    assert report["status"] == "PASS"
    assert not report["gate_blocking"] and report["finding_count"] == 0


def advisory_cell() -> None:
    # The vulnerable reference behind a caller gate drops to advisory: findings stay visible, status is not PASS.
    guarded = VULNERABLE.read_text(encoding="utf-8").replace(
        "uint256 publicOutput) external {",
        "uint256 publicOutput) external onlyOwner {",
    )
    assert guarded != VULNERABLE.read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "GuardedEscapeHatch.sol"
        path.write_text(guarded, encoding="utf-8")
        code, report = invoke(str(path))
    assert code == 0
    assert report["status"] == "ADVISORY"
    assert not report["gate_blocking"] and report["finding_count"] >= 1
    assert all(f["severity"] == "advisory" for f in report["findings"])


def built_in_cell() -> None:
    code, report = invoke("--self-test")
    assert code == 0
    assert report["self_test"] == "PASS"


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="custody-empty-") as tmp:
        code, report = invoke(tmp)
    assert code != 0
    assert report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("vulnerable reference produces a gate-blocking finding", vulnerable_cell)
cell("stored recipient binding is clean", bound_cell)
cell("advisory-only findings are not reported as PASS", advisory_cell)
cell("built-in reference comparison passes", built_in_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
