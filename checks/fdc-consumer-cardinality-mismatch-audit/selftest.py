#!/usr/bin/env python3
"""Self-test for the verified and consumed set cardinality check."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
FIXTURES = ROOT / "fixtures"
failures = 0


def run(check: Path, target: Path, *extra: str) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(check), str(target), *extra],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.returncode, json.loads(completed.stdout)


def cell(name: str, assertion: Callable[[], None]) -> None:
    global failures
    try:
        assertion()
    except (AssertionError, OSError, ValueError, SyntaxError) as exc:
        failures += 1
        print(f"FAIL: {name}: {exc}")
    else:
        print(f"PASS: {name}")


def fixture_cell(filename: str, expected_high: bool) -> None:
    code, report = run(CHECK, FIXTURES / filename)
    high = [
        item
        for item in report["findings"]
        if item["vuln_class"] == "fdc-consumer-cardinality-mismatch"
        and item["severity"] == "HIGH"
    ]
    assert code == 0 and report["schema"] == "openwatch.findings.v1"
    assert bool(high) is expected_high


for fixture_name, expected in {
    "Vulnerable.sol": True,
    "Safe.sol": False,
    "Generalization.sol": True,
    "BenignFullConsume.sol": False,
    "ClampedSafe.sol": False,
}.items():
    cell(
        f"{fixture_name} high finding={expected}",
        lambda name=fixture_name, high=expected: fixture_cell(name, high),
    )


def repo_mode_cell() -> None:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), "--repo", str(FIXTURES)],
        capture_output=True,
        text=True,
        check=False,
    )
    report = json.loads(completed.stdout)
    assert completed.returncode == 0
    assert report["mode"] == "repo"
    assert report["summary"]["files_scanned"] == 5


def insert_forced_return(path: Path, function_name: str) -> None:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    target = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == function_name
    )
    first = target.body[0]
    insert_index = first.lineno - 1
    if (
        isinstance(first, ast.Expr)
        and isinstance(first.value, ast.Constant)
        and isinstance(first.value.value, str)
    ):
        insert_index = first.end_lineno or insert_index
    lines = source.splitlines(keepends=True)
    body_line = lines[first.lineno - 1]
    indent = body_line[: len(body_line) - len(body_line.lstrip())]
    lines[insert_index:insert_index] = [f"{indent}return False\n"]
    mutated = "".join(lines)
    compile(mutated, str(path), "exec")
    path.write_text(mutated, encoding="utf-8")


def mutation_cell() -> None:
    original_hash = hashlib.sha256(CHECK.read_bytes()).hexdigest()
    _, baseline = run(CHECK, FIXTURES / "Vulnerable.sol")
    with tempfile.TemporaryDirectory(prefix="fdc-cardinality-mutation-") as tmp:
        mutant = Path(tmp) / "check.py"
        shutil.copy2(CHECK, mutant)
        insert_forced_return(mutant, "is_verification_call")
        _, changed = run(mutant, FIXTURES / "Vulnerable.sol")
    assert len(baseline["findings"]) != len(changed["findings"])
    assert hashlib.sha256(CHECK.read_bytes()).hexdigest() == original_hash


def no_network_cell() -> None:
    source = CHECK.read_text(encoding="utf-8")
    for token in ("socket", "urllib", "http", "requests", "curl", "subprocess-network"):
        assert token not in source


def readonly_cell() -> None:
    paths = sorted(FIXTURES.glob("*.sol"))
    before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
    for path in paths:
        run(CHECK, path)
    after = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
    assert before == after


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="fdc-cardinality-empty-") as tmp:
        code, report = run(CHECK, Path(tmp))
    assert code == 2
    assert report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("repository mode scans all five fixtures", repo_mode_cell)
cell("proof-call classifier mutation changes the positive result", mutation_cell)
cell("source has no network-capable token", no_network_cell)
cell("fixture bytes remain unchanged", readonly_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
