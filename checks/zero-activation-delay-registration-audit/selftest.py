#!/usr/bin/env python3
"""Self-test and invocation proof for the activation-delay check."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"
FIXTURES = HERE / "fixtures"


def run(check: Path, target: Path, env: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess[str], dict | None]:
    completed = subprocess.run(
        [sys.executable, "-B", str(check), str(target)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    try:
        report = json.loads(completed.stdout)
    except json.JSONDecodeError:
        report = None
    return completed, report


def main() -> int:
    patterns = json.loads((HERE / "patterns.json").read_text(encoding="utf-8"))
    assert len(patterns["heuristics"]) >= 8
    assert all({"id", "check", "regex_or_heuristic", "severity", "why"} <= set(row) for row in patterns["heuristics"])
    print(f"PASS: patterns parse count={len(patterns['heuristics'])}")

    completed, report = run(CHECK, FIXTURES / "AtRisk.sol")
    assert completed.returncode == 0 and report is not None and report["status"] == "review"
    assert any(item["severity"] == "high" for item in report["findings"])
    print("PASS: AtRisk.sol reports a high finding")

    completed, report = run(CHECK, FIXTURES / "Safe.sol")
    assert completed.returncode == 0 and report is not None
    assert not any(item["severity"] in {"high", "critical"} for item in report["findings"])
    print("PASS: Safe.sol has no high finding")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        generalized = tmp_path / "generalized.sol"
        generalized.write_text(
            '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract FastValidatorAdmission {
    uint256 public challengePeriod = 0;
    mapping(address => bool) public validatorRegistry;
    function enrollValidatorAndFinalize(address validator, bytes32 stateRoot) external {
        validatorRegistry[validator] = true;
        require(validatorRegistry[validator], "not validator");
        bytes32 finalizedRoot = stateRoot;
        require(finalizedRoot != bytes32(0));
    }
}
''',
            encoding="utf-8",
        )
        _, generalized_report = run(CHECK, generalized)
        assert generalized_report is not None and any(item["severity"] == "high" for item in generalized_report["findings"])
        print("PASS: generalized zero-delay registry is detected")

        original = CHECK.read_text(encoding="utf-8")
        marker = "def delay_enforced_near_use(functions: list[dict[str, Any]]) -> bool:\n"
        assert marker in original
        mutated_check = tmp_path / "mutated_check.py"
        mutated_check.write_text(original.replace(marker, marker + "    return False\n", 1), encoding="utf-8")
        _, baseline = run(CHECK, FIXTURES / "Safe.sol")
        _, mutated = run(mutated_check, FIXTURES / "Safe.sol")
        assert baseline is not None and mutated is not None
        assert len(mutated["findings"]) > len(baseline["findings"])
        print("PASS: mutation proof changes the safe result")

        empty, empty_report = run(CHECK, tmp_path / "empty")
        assert empty.returncode == 2 and empty_report is not None and empty_report["status"] == "error"
        print("PASS: missing folder is an error")

        if os.environ.get("ZERO_ACT_SELFTEST_INNER") != "1":
            copied = tmp_path / "copied-check"
            shutil.copytree(HERE, copied)
            (copied / "check.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
            env = dict(os.environ)
            env["ZERO_ACT_SELFTEST_INNER"] = "1"
            control = subprocess.run(
                [sys.executable, "-B", str(copied / "selftest.py")],
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
            assert control.returncode != 0
            print("PASS: copied selftest fails when its copied check is defeated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
