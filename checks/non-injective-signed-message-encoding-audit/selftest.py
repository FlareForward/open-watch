#!/usr/bin/env python3
"""Self-test for the signed-message encoding check."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"
FIXTURES = HERE / "fixtures"


def run(targets: list[Path], enforce: bool = False) -> tuple[subprocess.CompletedProcess[str], dict]:
    command = [sys.executable, "-B", str(CHECK)]
    if enforce:
        command.append("--enforce")
    command.extend(str(target) for target in targets)
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    return completed, json.loads(completed.stdout)


def main() -> int:
    positive = {
        "VulnerableBridgePositive.sol": "recipientBytes/amountBytes",
        "GeneralizationPositive.sol": "makerData/takerData",
    }
    negative = (
        "AbiEncodeNegative.sol",
        "Eip712Negative.sol",
        "SingleDynamicNegative.sol",
        "NonSignatureNegative.sol",
    )
    for name, evidence in positive.items():
        completed, report = run([FIXTURES / name])
        assert completed.returncode == 0 and report["status"] == "review"
        assert any(evidence in item["evidence"] for item in report["findings"])
        print(f"PASS: {name} reports adjacent dynamic operands")

    for name in negative:
        completed, report = run([FIXTURES / name])
        assert completed.returncode == 0 and report["status"] == "pass" and not report["findings"]
        print(f"PASS: {name} is clean")

    enforced, _ = run([FIXTURES / name for name in positive], enforce=True)
    assert enforced.returncode == 2
    print("PASS: --enforce blocks high findings")

    with tempfile.TemporaryDirectory() as tmp:
        empty, report = run([Path(tmp)])
        assert empty.returncode == 2 and report["status"] == "error"
        print("PASS: empty folder is an error")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
