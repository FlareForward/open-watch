#!/usr/bin/env python3
"""Exercise stale checkpoint rules against the local source corpus."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"
FIXTURES = HERE / "fixtures"
FAILURES = 0


def run(path: Path) -> tuple[subprocess.CompletedProcess[str], dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(path)], capture_output=True, text=True, check=False
    )
    return completed, json.loads(completed.stdout)


def cell(name: str, test: object) -> None:
    global FAILURES
    try:
        test()
    except Exception as exc:
        FAILURES += 1
        print(f"FAIL {name}: {exc}")
    else:
        print(f"PASS {name}")


def expect(path: Path, finding: bool) -> None:
    completed, report = run(path)
    assert report["schema"] == "openwatch.findings.v1"
    assert bool(report["findings"]) is finding, report
    assert report["status"] == ("review-needed" if finding else "no-structural-match")
    assert not report["errors"], report
    assert completed.returncode == (1 if finding else 0)
    for item in report["findings"]:
        assert all(item.get(field) for field in ("F", "A", "L", "path_skipping_L_write"))


for path in sorted((FIXTURES / "positive").glob("*.sol")):
    cell(f"positive/{path.name}", lambda path=path: expect(path, True))

for path in sorted((FIXTURES / "held-out-positive").glob("*.sol")):
    cell(f"held-out-positive/{path.name}", lambda path=path: expect(path, True))

for path in sorted((FIXTURES / "negative").glob("*.sol")):
    cell(f"negative/{path.name}", lambda path=path: expect(path, False))

cell(
    "mutation/WriteInsideBranchFinding.sol",
    lambda: expect(FIXTURES / "mutation" / "WriteInsideBranchFinding.sol", True),
)
cell(
    "mutation/WriteAfterBranchClean.sol",
    lambda: expect(FIXTURES / "mutation" / "WriteAfterBranchClean.sol", False),
)
cell(
    "interface-only import path scans without an error",
    lambda: expect(FIXTURES / "negative" / "InterfaceOnlyImport.sol", False),
)


def empty_scan() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        completed, report = run(Path(tmp))
    assert completed.returncode == 2
    assert report["status"] == "UNMEASURED"
    assert report["errors"] == ["no Solidity files found"]


cell("empty scan is unmeasured", empty_scan)


def mixed_findings_and_error() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        mixed = Path(tmp)
        positive = next((FIXTURES / "positive").glob("*.sol"))
        (mixed / "Positive.sol").write_bytes(positive.read_bytes())
        (mixed / "Broken.sol").write_text(
            "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
        )
        _, report = run(mixed)
    assert report["status"] == "review-needed"
    assert report["findings"] and report["errors"]
    assert "Broken.sol" in json.dumps(report["errors"])


cell("findings outrank per-file errors", mixed_findings_and_error)
raise SystemExit(1 if FAILURES else 0)
