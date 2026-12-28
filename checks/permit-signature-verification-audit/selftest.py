#!/usr/bin/env python3
"""Self-test and mutation proof for the permit signature check."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"
FIXTURES = HERE / "fixtures"


def run(check: Path, target: Path) -> tuple[subprocess.CompletedProcess[str], dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(check), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed, json.loads(completed.stdout)


def high_count(report: dict) -> int:
    return sum(
        1
        for item in report["findings"]
        if item.get("vuln_class") == "permit-signature-verification"
        and item.get("severity") in {"HIGH", "CRITICAL"}
    )


def main() -> int:
    for name, expected in (("positive.sol", True), ("negative.sol", False)):
        completed, report = run(CHECK, FIXTURES / name)
        assert completed.returncode == 0 and report["schema"] == "openwatch.findings.v1"
        assert bool(high_count(report)) is expected
        print(f"PASS: {name} high_findings={high_count(report)}")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        variant = tmp_path / "renamed-variant.sol"
        variant.write_text(
            '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
contract PermitVariant {
    mapping(address => mapping(address => uint256)) public spendingPower;
    mapping(address => uint256) public nonces;
    bytes32 public immutable DOMAIN_SEPARATOR;
    event Approval(address indexed holder, address indexed spender, uint256 amount);
    constructor() { DOMAIN_SEPARATOR = keccak256(abi.encode(block.chainid, address(this))); }
    function permit(address holder, address spender, uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encodePacked(DOMAIN_SEPARATOR, holder, spender, amount, deadline));
        address accountFromSig = ecrecover(digest, v, r, s);
        spendingPower[accountFromSig][spender] = amount;
        emit Approval(accountFromSig, spender, amount);
        nonces[holder] = nonces[holder] + 1;
    }
}
''',
            encoding="utf-8",
        )
        _, report = run(CHECK, variant)
        assert high_count(report) >= 1
        print("PASS: renamed permit variant is detected")

        original = CHECK.read_text(encoding="utf-8")
        marker = "def approval_sink(function: FunctionBlock, variable: str) -> tuple[int, str] | None:\n"
        assert marker in original
        mutated_check = tmp_path / "mutated_check.py"
        mutated_check.write_text(original.replace(marker, marker + "    return None\n", 1), encoding="utf-8")
        _, baseline = run(CHECK, FIXTURES / "positive.sol")
        _, mutated = run(mutated_check, FIXTURES / "positive.sol")
        assert high_count(baseline) > high_count(mutated)
        print("PASS: mutation proof changes the positive result")

        empty, report = run(CHECK, tmp_path / "empty")
        assert empty.returncode == 2 and report["status"] == "error"
        print("PASS: missing folder is an error")

    source = CHECK.read_text(encoding="utf-8").casefold()
    network_terms = ("url" + "lib", "requ" + "ests", "sock" + "et", "cu" + "rl", "wg" + "et", "net" + "cat")
    assert not any(term in source for term in network_terms)
    print("PASS: check.py contains no network-capable token")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
