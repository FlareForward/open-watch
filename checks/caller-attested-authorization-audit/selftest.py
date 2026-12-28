#!/usr/bin/env python3
"""Self-test for the caller-attested authorization check."""

from __future__ import annotations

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
        [sys.executable, "-B", str(CHECK), *flags, str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed, json.loads(completed.stdout)


def count(report: dict, rule: str) -> int:
    return sum(1 for item in report["findings"] if item["rule_id"].startswith(rule))


def main() -> int:
    cases = (
        (FIXTURES / "positive" / "SpoofableModuleAdapter.sol", (1, 1, 1)),
        (FIXTURES / "positive" / "FactoryAttestedCallback.sol", (1, 0, 0)),
        (FIXTURES / "negative" / "BoundSafeAdapter.sol", (0, 0, 0)),
    )
    for target, expected in cases:
        completed, report = run(target)
        actual = tuple(count(report, rule) for rule in ("CAA-001", "CAA-002", "CAA-003"))
        assert completed.returncode == 0 and report["schema"] == "openwatch.findings.v1"
        assert actual == expected, (target.name, actual, expected)
        assert report["status"] == ("review" if any(expected) else "pass")
        print(f"PASS: {target.name} rules={actual}")

        enforced, _ = run(target, "--enforce")
        assert enforced.returncode == (1 if any(expected) else 0)
        print(f"PASS: {target.name} enforce exit={enforced.returncode}")

    source = (FIXTURES / "negative" / "BoundSafeAdapter.sol").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        mutant = Path(tmp) / "BoundSafeAdapterMutant.sol"
        mutant.write_text(
            "\n".join(line for line in source.splitlines() if "boundSafes[msg.sender]" not in line) + "\n",
            encoding="utf-8",
        )
        _, report = run(mutant)
        assert count(report, "CAA-001") == 1
        print("PASS: removing the independent binding makes CAA-001 fire")

    with tempfile.TemporaryDirectory() as tmp:
        _, report = run(Path(tmp))
        assert report["status"] == "error"
        print("PASS: empty folder is an error")

    with tempfile.TemporaryDirectory() as tmp:
        mixed = Path(tmp)
        (mixed / "Positive.sol").write_bytes(
            (FIXTURES / "positive" / "SpoofableModuleAdapter.sol").read_bytes()
        )
        (mixed / "Broken.sol").write_text(
            "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
        )
        _, report = run(mixed)
        assert report["status"] == "review"
        assert report["findings"]
        assert any(item["severity"] == "ERROR" for item in report["statuses"])
        print("PASS: findings outrank per-file errors")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
