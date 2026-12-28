#!/usr/bin/env python3
"""Self-test for the transient and persistent store collision check."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
FIXTURES = ROOT / "fixtures"
PATTERNS = ROOT / "patterns" / "tstore-collision-signatures.json"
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


def static_fixture_cell(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    assert "pragma solidity" in source
    assert source.count("{") == source.count("}")
    assert "transient" in source
    assert "delete transientGuard" in source
    assert "delete persistentGuard" in source


def fixture_cell(
    name: str,
    status: str,
    count: int,
    rule: str | None,
    severity: str | None,
    affected: bool,
    overlapping_range: bool,
) -> None:
    path = FIXTURES / name
    static_fixture_cell(path)
    code, report = run(path)
    assert code == 0, report
    assert report["schema"] == "openwatch.findings.v1"
    assert report["status"] == status
    assert report["summary"]["findings"] == count
    assert report["summary"]["findings"] == len(report["findings"])
    conditions = report["metadata"]["conditions"]
    assert conditions["affected_solc_0_8_28_to_0_8_33"] is affected
    assert conditions["compiler_range_can_resolve_to_affected_solc_0_8_28_to_0_8_33"] is overlapping_range
    if rule is not None:
        matches = [item for item in report["findings"] if item["rule"] == rule and item["severity"] == severity]
        assert len(matches) == count, report["findings"]
        for finding in matches:
            required = {"id", "rule", "file", "line", "site", "severity", "reason", "code"}
            assert required <= set(finding)
            source_lines = Path(finding["file"]).read_text(encoding="utf-8").splitlines()
            assert finding["code"] == source_lines[finding["line"] - 1].strip()


CASES = (
    ("AtRisk.sol", "review-needed", 1, "partial-tstore-sstore-collision-risk", "MEDIUM", True, False),
    ("Safe.sol", "pass", 0, None, None, False, False),
    ("negative_heldout_pinned_safe.sol", "pass", 0, None, None, False, False),
    ("positive_heldout_0_8_30.sol", "review-needed", 1, "solc-tstore-sstore-cache-key-collision", "HIGH", True, False),
    ("positive_floating_pragma_overlap.sol", "review-needed", 1, "partial-tstore-sstore-collision-risk", "MEDIUM", False, True),
    ("negative_pinned_below_range.sol", "pass", 0, None, None, False, False),
)
for case in CASES:
    cell(f"{case[0]} static and detector result", lambda current=case: fixture_cell(*current))


def patterns_cell() -> None:
    patterns = json.loads(PATTERNS.read_text(encoding="utf-8"))
    assert len(patterns) >= 8
    assert {entry.get("condition") for entry in patterns} == {1, 2, 3, 4}
    required = {"id", "condition", "regex_or_heuristic", "severity", "why"}
    assert all(required <= set(entry) for entry in patterns)


def aggregate_cell() -> None:
    code, report = run(FIXTURES)
    assert code == 0
    assert report["status"] == "review-needed"
    assert any(item["severity"] == "HIGH" for item in report["findings"])


def source_safety_cell() -> None:
    tree = ast.parse(CHECK.read_text(encoding="utf-8"))
    blocked = {"socket", "urllib", "requests", "http", "subprocess"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not any(alias.name.split(".", 1)[0] in blocked for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".", 1)[0] not in blocked


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="store-collision-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code == 2
    assert report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("pattern signatures cover all four conditions", patterns_cell)
cell("fixture directory includes a high collision finding", aggregate_cell)
cell("source uses no network or process module", source_safety_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
