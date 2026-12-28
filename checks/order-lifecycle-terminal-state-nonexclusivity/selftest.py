#!/usr/bin/env python3
"""Self-test for the terminal-state nonexclusivity check."""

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
failures = 0


def run(target: Path, report_path: Path | None = None) -> tuple[int, dict]:
    command = [sys.executable, "-B", str(CHECK), str(target)]
    if report_path is not None:
        command.extend(["--report", str(report_path)])
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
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


def positive_cell(name: str, paths: set[str], mapping: str | None = None) -> None:
    code, report = run(FIXTURES / name)
    assert code == 1
    assert report["schema"] == "openwatch.findings.v1"
    assert report["status"] == "review-needed"
    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    assert {finding["path_a"], finding["path_b"]} == paths
    assert finding["severity"] == "HIGH" and finding["review_required"] is True
    if mapping:
        assert finding["record_mapping"] == mapping


def clean_cell(name: str) -> None:
    code, report = run(FIXTURES / name)
    assert code == 0
    assert report["status"] == "pass" and not report["findings"]


cell("direct settle and cancel pair is reported", lambda: positive_cell("positive-direct.sol", {"completeAuction", "delist"}))
cell("generalized fulfill and withdraw pair is reported", lambda: positive_cell("positive-generalization.sol", {"fulfillOrder", "withdrawBid"}, "orders"))
for clean_name in (
    "negative-mutual-exclusion.sol",
    "negative-delete-guard.sol",
    "negative-admin-fee-sweep.sol",
    "negative-claimed-idempotent.sol",
):
    cell(f"{clean_name} is clean", lambda name=clean_name: clean_cell(name))


def report_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="order-report-") as tmp:
        report_path = Path(tmp) / "nested" / "report.json"
        code, stdout_report = run(FIXTURES / "negative-admin-fee-sweep.sol", report_path)
        assert code == 0
        assert report_path.is_file()
        assert json.loads(report_path.read_text(encoding="utf-8")) == stdout_report


def source_safety_cell() -> None:
    tree = ast.parse(CHECK.read_text(encoding="utf-8"))
    blocked = {"socket", "urllib", "http", "requests", "subprocess", "ftplib", "telnetlib"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not any(alias.name.split(".", 1)[0] in blocked for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".", 1)[0] not in blocked


def readonly_cell() -> None:
    before = sha256(b"".join(path.read_bytes() for path in sorted(FIXTURES.glob("*.sol")))).hexdigest()
    run(FIXTURES / "negative-admin-fee-sweep.sol")
    after = sha256(b"".join(path.read_bytes() for path in sorted(FIXTURES.glob("*.sol")))).hexdigest()
    assert before == after


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="order-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code == 2 and report["status"] == "error"
    assert report["errors"] == ["no Solidity files found"]


cell("report path is exact and parent folders are created", report_cell)
cell("source has no network or child-process imports", source_safety_cell)
cell("fixture bytes stay unchanged", readonly_cell)
cell("empty target is an error", empty_cell)
raise SystemExit(1 if failures else 0)
