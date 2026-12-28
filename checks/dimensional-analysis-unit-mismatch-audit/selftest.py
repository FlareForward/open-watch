#!/usr/bin/env python3
"""Self-test for the dimensional analysis unit mismatch check."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
FIXTURES = ROOT / "fixtures"
PATTERNS = ROOT / "patterns" / "dimensional-mismatch-heuristics.json"
failures = 0


def run(target: Path) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target)],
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


def finding_cell(name: str, rule: str) -> None:
    code, report = run(FIXTURES / name)
    assert code == 1
    assert report["schema"] == "openwatch.findings.v1"
    assert report["status"] == "review-needed"
    assert any(item["id"] == rule for item in report["findings"])
    assert all(item.get("kind") == "dimensional-review-needed" for item in report["findings"])


def clean_cell(name: str) -> None:
    code, report = run(FIXTURES / name)
    assert code == 0
    assert report["status"] == "pass"
    assert report["summary"]["medium_or_higher"] == 0


def patterns_cell() -> None:
    data = json.loads(PATTERNS.read_text(encoding="utf-8"))
    patterns = data["patterns"]
    assert len(patterns) >= 8
    assert {1, 2, 3, 4} <= {item["phase"] for item in patterns}
    assert len({item["id"] for item in patterns}) == len(patterns)


def source_safety_cell() -> None:
    tree = ast.parse(CHECK.read_text(encoding="utf-8"))
    blocked = {"socket", "urllib", "requests", "http", "subprocess"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not any(alias.name.split(".", 1)[0] in blocked for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".", 1)[0] not in blocked


def fixture_integrity_cell() -> None:
    paths = sorted(FIXTURES.glob("*.sol"))
    before = sha256(b"".join(path.read_bytes() for path in paths)).hexdigest()
    for path in paths:
        run(path)
    after = sha256(b"".join(path.read_bytes() for path in paths)).hexdigest()
    assert before == after


def generalized_source_cell() -> None:
    source = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract GeneralizedMismatch {
    mapping(address => uint256) public credits;

    function credit(address user, uint256 quantity, uint256 oracleRate) external returns (uint256 creditedAssets) {
        creditedAssets = quantity * oracleRate;
        credits[user] += creditedAssets;
    }
}
"""
    with tempfile.TemporaryDirectory(prefix="dimension-general-") as tmp:
        target = Path(tmp) / "GeneralizedMismatch.sol"
        target.write_text(source, encoding="utf-8")
        code, report = run(target)
    assert code == 1
    assert any(item["id"] == "DAUM-001-price-amount-missing-scale" for item in report["findings"])


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="dimension-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code == 2
    assert report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("heuristics cover all four analysis phases", patterns_cell)
cell("price amount mismatch is reported", lambda: finding_cell("Vulnerable.sol", "DAUM-001-price-amount-missing-scale"))
cell("scaled arithmetic fixture is clean", lambda: clean_cell("Safe.sol"))
cell("runtime decimals use is reported", lambda: finding_cell("VulnerableDecimals.sol", "DAUM-011-runtime-mutable-external-decimals"))
cell("cached decimals fixture is clean", lambda: clean_cell("SafeDecimals.sol"))
cell("generalized runtime decimals use is reported", lambda: finding_cell("GeneralizationDecimals.sol", "DAUM-011-runtime-mutable-external-decimals"))
cell("generalized price amount source is reported", generalized_source_cell)
cell("source uses no network or child-process imports", source_safety_cell)
cell("fixture bytes stay unchanged", fixture_integrity_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
