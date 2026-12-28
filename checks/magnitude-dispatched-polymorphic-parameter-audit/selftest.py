#!/usr/bin/env python3
"""Run generated fixtures for magnitude-dispatched parameters."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


CHECK_ROOT = Path(__file__).resolve().parent
CHECK = CHECK_ROOT / "check.py"

POSITIVE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract PolymorphicToken {
    uint256 public constant maxTotalSupplyERC721 = 50;
    mapping(address => uint256) public balanceOf;
    mapping(uint256 => address) private ownerOf;
    function transfer(address to, uint256 valueOrId) external returns (bool) {
        if (valueOrId <= maxTotalSupplyERC721) {
            _transferERC20(msg.sender, to, 1e18);
            _transferERC721(msg.sender, to, valueOrId);
        } else {
            _transferERC20(msg.sender, to, valueOrId);
        }
        return true;
    }
    function _transferERC20(address from, address to, uint256 amount) internal {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
    function _transferERC721(address from, address to, uint256 id) internal {
        require(ownerOf[id] == from, "not owner");
        ownerOf[id] = to;
    }
}
"""

NEGATIVE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract PlainToken {
    mapping(address => uint256) public balanceOf;
    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
"""


def run(target: Path, *flags: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECK), str(target), *flags],
        cwd=target.parent,
        text=True,
        capture_output=True,
        check=False,
    )


def cell(label: str, target: Path, status: str, enforce_code: int) -> bool:
    completed = run(target)
    try:
        report = json.loads(completed.stdout)
        ok = (
            completed.returncode == 0
            and report["schema"] == "openwatch.findings.v1"
            and report["status"] == status
            and run(target, "--enforce").returncode == enforce_code
        )
    except (KeyError, json.JSONDecodeError):
        ok = False
    print(f"{'PASS' if ok else 'FAIL'} {label}")
    return ok


def main() -> int:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        positive = root / "positive"
        negative = root / "negative"
        empty = root / "empty"
        positive.mkdir()
        negative.mkdir()
        empty.mkdir()
        (positive / "PolymorphicToken.sol").write_text(POSITIVE, encoding="utf-8")
        (negative / "PlainToken.sol").write_text(NEGATIVE, encoding="utf-8")
        results = [
            cell("generated positive", positive, "review", 1),
            cell("generated negative", negative, "pass", 0),
            cell("generated empty scope", empty, "error", 1),
        ]
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
