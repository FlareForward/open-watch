#!/usr/bin/env python3
"""Self-test for the ERC-4337 validation mutation check."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"
FIXTURES = HERE / "fixtures"


def run(target: Path, *flags: str) -> tuple[subprocess.CompletedProcess[str], dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target), *flags],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed, json.loads(completed.stdout)


def main() -> int:
    expected_paths = {
        "DirectApproval.sol": ["validateUserOp"],
        "HelperApproval.sol": ["validatePaymasterUserOp", "_scoreVoucher", "_grantVoucher"],
        "DerivedDelegatecall.sol": ["validatePaymasterUserOp", "_dispatch"],
    }
    for fixture in sorted((FIXTURES / "positive").glob("*.sol")):
        completed, report = run(fixture)
        assert completed.returncode == 1 and report["status"] == "review"
        assert len(report["findings"]) == 1
        assert report["findings"][0]["callpath"] == expected_paths[fixture.name]
        print(f"PASS: {fixture.name} callpath={report['findings'][0]['callpath']}")

    for fixture in sorted((FIXTURES / "negative").glob("*.sol")):
        completed, report = run(fixture)
        assert completed.returncode == 0 and report["status"] == "pass" and not report["findings"]
        print(f"PASS: {fixture.name} is clean")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        empty, report = run(tmp_path)
        assert empty.returncode == 2 and report["status"] == "error"
        print("PASS: empty folder is an error")

        report_path = tmp_path / "any" / "report.json"
        completed, report = run(FIXTURES / "negative" / "ExecuteOnly.sol", "--report", str(report_path))
        assert completed.returncode == 0 and report_path.is_file()
        assert json.loads(report_path.read_text(encoding="utf-8")) == report
        print("PASS: --report writes to the exact requested path")

    tree = ast.parse(CHECK.read_text(encoding="utf-8"))
    forbidden = {"socket", "urllib", "http", "requests", "subprocess", "ftplib", "smtplib"}
    imports = {
        alias.name.split(".", 1)[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    } | {
        (node.module or "").split(".", 1)[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
    }
    assert not imports & forbidden
    print("PASS: check has no network or process imports")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
