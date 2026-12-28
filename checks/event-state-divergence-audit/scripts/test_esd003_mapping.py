from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "check.py"


def write_sol(root: Path, name: str, source: str) -> Path:
    path = root / name
    path.write_text(source, encoding="utf-8")
    return path


def run_detector(path: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(path), "--json", *extra],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def report_for(path: Path, *extra: str) -> tuple[subprocess.CompletedProcess[str], dict]:
    proc = run_detector(path, *extra)
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"invalid JSON output\nstdout={proc.stdout}\nstderr={proc.stderr}") from exc
    return proc, report


def low_esd003_findings(report: dict) -> list[dict[str, object]]:
    return [
        item
        for item in report["findings"]
        if item["rule_id"] == "ESD-003" and item["severity"] == "LOW"
    ]


class ESD003MappingPrecisionTests(unittest.TestCase):
    def assert_no_esd003(self, report: dict) -> None:
        self.assertEqual(low_esd003_findings(report), [])

    def assert_low_esd003(self, report: dict) -> None:
        self.assertTrue(low_esd003_findings(report), report)

    def assert_examined_candidates(self, report: dict) -> None:
        self.assertGreater(
            report["summary"]["candidate_functions_examined"],
            0,
            "detector examined zero candidate functions; this would be a vacuous pass",
        )

    def test_erc20_shaped_mapping_key_delta_emits_are_not_esd003(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = write_sol(
                Path(tmp),
                "TokenLike.sol",
                """
                pragma solidity ^0.8.20;

                contract TokenLike {
                    mapping(address => uint256) public balances;

                    event Deposited(address indexed who, uint256 amount);
                    event Withdrawn(address indexed who, uint256 amount);
                    event Transfer(address indexed from, address indexed to, uint256 value);

                    function deposit(address who, uint256 amount) external {
                        balances[who] = balances[who] + amount;
                        emit Deposited(who, amount);
                    }

                    function withdraw(address who, uint256 amount) external {
                        balances[who] = balances[who] - amount;
                        emit Withdrawn(who, amount);
                    }

                    function transfer(address to, uint256 value) external {
                        balances[msg.sender] -= value;
                        balances[to] += value;
                        emit Transfer(msg.sender, to, value);
                    }
                }
                """,
            )
            proc, report = report_for(target)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assert_examined_candidates(report)
            self.assert_no_esd003(report)
            self.assertEqual(report["summary"]["findings_count"], 0)

    def test_pre_assignment_alias_still_fires_low(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = write_sol(
                Path(tmp),
                "StaleRate.sol",
                """
                pragma solidity ^0.8.20;

                contract StaleRate {
                    uint256 public rate;
                    event RateChanged(uint256 rate);

                    function setRate(uint256 newRate) external {
                        uint256 oldRate = rate;
                        rate = newRate;
                        emit RateChanged(oldRate);
                    }
                }
                """,
            )
            _proc, report = report_for(target)
            self.assert_low_esd003(report)

    def test_scalar_write_without_corresponding_emit_still_fires_low(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = write_sol(
                Path(tmp),
                "ScalarMismatch.sol",
                """
                pragma solidity ^0.8.20;

                contract ScalarMismatch {
                    uint256 public value;
                    event Ping(uint256 when);

                    function set(uint256 newValue) external {
                        value = newValue;
                        emit Ping(block.timestamp);
                    }
                }
                """,
            )
            _proc, report = report_for(target)
            self.assert_low_esd003(report)

    def test_mapping_emit_without_key_or_delta_still_fires_low(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = write_sol(
                Path(tmp),
                "MappingMismatch.sol",
                """
                pragma solidity ^0.8.20;

                contract MappingMismatch {
                    mapping(address => uint256) public balances;
                    event Ping(uint256 when);

                    function credit(address who, uint256 amount) external {
                        balances[who] += amount;
                        emit Ping(block.timestamp);
                    }
                }
                """,
            )
            _proc, report = report_for(target)
            self.assert_low_esd003(report)

    def test_nested_mapping_approve_key_and_value_emit_is_not_esd003(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = write_sol(
                Path(tmp),
                "AllowanceLike.sol",
                """
                pragma solidity ^0.8.20;

                contract AllowanceLike {
                    mapping(address => mapping(address => uint256)) public allowance;
                    event Approval(address indexed owner, address indexed spender, uint256 value);

                    function approve(address spender, uint256 amount) external {
                        allowance[msg.sender][spender] = amount;
                        emit Approval(msg.sender, spender, amount);
                    }
                }
                """,
            )
            proc, report = report_for(target)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assert_examined_candidates(report)
            self.assert_no_esd003(report)
            self.assertEqual(report["summary"]["findings_count"], 0)


if __name__ == "__main__":
    unittest.main()
