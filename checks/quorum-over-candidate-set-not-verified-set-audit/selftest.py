#!/usr/bin/env python3
"""Self-test for the quorum candidate-set check."""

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


def run(target: Path, enforce: bool = False) -> tuple[int, dict]:
    command = [sys.executable, "-B", str(CHECK), str(target)]
    if enforce:
        command.append("--enforce")
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    return completed.returncode, json.loads(completed.stdout)


def cell(name: str, assertion: Callable[[], None]) -> None:
    global failures
    try:
        assertion()
    except (AssertionError, OSError, ValueError) as exc:
        failures += 1
        print(f"PASS: {name}" if False else f"FAIL: {name}: {exc}")
    else:
        print(f"PASS: {name}")


def high_rule_cell(fixture: str, rule: str) -> None:
    code, report = run(FIXTURES / fixture)
    assert code == 0
    high = [item for item in report["findings"] if item["severity"] == "HIGH"]
    assert len(report["findings"]) == 1 and len(high) == 1
    assert high[0]["rule_id"] == rule


def clean_candidate_cell(fixture: str) -> None:
    code, report = run(FIXTURES / fixture)
    assert code == 0
    assert report["status"] == "pass" and not report["findings"]
    assert report["summary"]["files_scanned"] >= 1
    assert report["summary"]["candidate_functions_examined"] >= 1


cell("length quorum reports LENGTH_AS_QUORUM", lambda: high_rule_cell("LengthQuorumMultisig.sol", "LENGTH_AS_QUORUM"))
cell("uncounted approvals report UNDOMINATED_APPROVAL_COUNTER", lambda: high_rule_cell("UncountedApprovals.sol", "UNDOMINATED_APPROVAL_COUNTER"))
cell("sorted multisig is a non-vacuous pass", lambda: clean_candidate_cell("CorrectSortedMultisig.sol"))
cell("preflight plus verified counter is a non-vacuous pass", lambda: clean_candidate_cell("PreflightThenCorrect.sol"))


def aggregate_cell() -> None:
    code, report = run(FIXTURES)
    high = [item for item in report["findings"] if item["severity"] == "HIGH"]
    assert code == 0
    assert len(report["findings"]) == 2 and len(high) == 2


def no_candidate_cell() -> None:
    code, report = run(FIXTURES / "NoCandidates.sol")
    enforce_code, enforced = run(FIXTURES / "NoCandidates.sol", enforce=True)
    assert code == 0
    assert report["status"] == "NO_CANDIDATES_FOUND"
    assert report["summary"]["candidate_functions_examined"] == 0
    assert enforce_code == 3 and enforced["status"] == "NO_CANDIDATES_FOUND"


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="quorum-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code == 3
    assert report["schema"] == "openwatch.findings.v1"
    assert report["status"] == "NO_SOLIDITY_FILES_FOUND"
    assert report["errors"] == ["no Solidity files found"]


cell("aggregate scan reports exactly two high findings", aggregate_cell)
cell("no-candidate status and enforce exit are preserved", no_candidate_cell)
cell("empty target is not a clean result", empty_cell)
raise SystemExit(1 if failures else 0)
