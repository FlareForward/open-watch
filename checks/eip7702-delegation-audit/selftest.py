#!/usr/bin/env python3
"""Self-test for the EIP-7702 delegation check."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"


def run(target: Path) -> tuple[subprocess.CompletedProcess[str], dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed, json.loads(completed.stdout)


def main() -> int:
    positive, report = run(HERE / "fixtures" / "positive")
    detectors = {item["detector"] for item in report["findings"]}
    assert positive.returncode == 0 and report["status"] == "review"
    assert {"tx-origin-eoa-check", "unprotected-initialize"} <= detectors
    code_length = [item for item in report["findings"] if item["detector"] == "extcodesize-eoa-gate"]
    assert len(code_length) == 2
    by_file = {item["file"]: item for item in code_length}
    low = by_file["CodeLengthReview.sol"]
    medium = by_file["CodeLengthValueTransfer.sol"]
    assert low["severity"] == "low" and len(low["sites"]) == 2
    assert all(not site["protects_value_transfer"] for site in low["sites"])
    assert medium["severity"] == "medium" and len(medium["sites"]) == 1
    assert medium["sites"][0]["protects_value_transfer"] is True
    print(f"PASS: positive fixture detectors={','.join(sorted(detectors))}")

    negative, report = run(HERE / "fixtures" / "negative")
    assert negative.returncode == 0 and report["status"] == "pass" and report["findings"] == []
    print("PASS: guarded fixture is clean")

    with tempfile.TemporaryDirectory() as tmp:
        empty, report = run(Path(tmp))
        assert empty.returncode == 2 and report["status"] == "error"
        assert report["errors"] == ["no Solidity files found"]
        print("PASS: empty folder is an error")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
