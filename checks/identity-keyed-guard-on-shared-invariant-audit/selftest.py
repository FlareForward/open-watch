#!/usr/bin/env python3
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent
DETECT = ROOT / "check.py"
POSITIVE = ROOT / "fixtures" / "positive"
NEGATIVE = ROOT / "fixtures" / "negative"
RULE_ID = "IDENTITY_KEYED_GUARD_ON_SHARED_INVARIANT"


def run_detect(*paths, extra_args=()):
    proc = subprocess.run(
        [sys.executable, str(DETECT), *extra_args, *(str(path) for path in paths)],
        text=True,
        capture_output=True,
        check=False,
    )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"detector did not emit JSON\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}") from exc
    return proc, payload


class DetectTests(unittest.TestCase):
    def assertFinding(self, payload):
        self.assertEqual(payload["schema"], "openwatch.findings.v1")
        self.assertEqual(payload["status"], "FINDINGS_REPORTED", payload)
        self.assertGreaterEqual(payload["summary"]["finding_count"], 1, payload)
        self.assertEqual(payload["summary"], payload["summary_tail"])
        self.assertEqual(payload["summary_block"], payload["summary_block_tail"])
        self.assertTrue(any(item["rule_id"] == RULE_ID for item in payload["findings"]), payload)

    def assertNoFinding(self, payload):
        self.assertEqual(payload["schema"], "openwatch.findings.v1")
        self.assertEqual(payload["status"], "NO_FINDINGS", payload)
        self.assertEqual(payload["summary"]["severity"], "CHECKED", payload)
        self.assertEqual(payload["summary"]["finding_count"], 0, payload)
        self.assertEqual(payload["summary"], payload["summary_tail"])
        self.assertEqual(payload["summary_block"], payload["summary_block_tail"])

    def test_tx_origin_positive_fires(self):
        proc, payload = run_detect(POSITIVE / "tx_origin_shared_pool_price.sol")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFinding(payload)
        text = json.dumps(payload)
        self.assertIn("tx.origin", text)
        self.assertIn("getSlot0", text)

    def test_msg_sender_positive_fires_with_caveat(self):
        proc, payload = run_detect(POSITIVE / "msg_sender_shared_balance.sol")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFinding(payload)
        text = json.dumps(payload)
        self.assertIn("msg.sender", text)
        self.assertIn("would have held against the SpiralHookV2 incident", text)

    def test_address_parameter_positive_fires(self):
        proc, payload = run_detect(POSITIVE / "address_param_shared_supply.sol")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFinding(payload)
        self.assertIn("address parameter", json.dumps(payload))

    def test_per_user_cooldown_negative_does_not_fire(self):
        proc, payload = run_detect(NEGATIVE / "per_user_cooldown.sol")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNoFinding(payload)

    def test_global_guard_negative_does_not_fire(self):
        proc, payload = run_detect(NEGATIVE / "global_guard_shared_invariant.sol")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNoFinding(payload)

    def test_same_named_modifier_does_not_cross_contracts(self):
        source = """pragma solidity ^0.8.24;

contract GuardedPool {
    mapping(address => uint256) private lastBlock;
    uint256 public totalSupply;

    modifier guarded() {
        require(block.number > lastBlock[msg.sender]);
        _;
        lastBlock[msg.sender] = block.number;
    }

    function borrow() external guarded returns (uint256) {
        return totalSupply;
    }
}

contract UnrelatedPool {
    uint256 public totalSupply;
    modifier guarded() { _; }
    function mint() external guarded returns (uint256) {
        return totalSupply;
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "TwoPools.sol"
            path.write_text(source, encoding="utf-8")
            proc, payload = run_detect(path)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFinding(payload)
        symbols = {finding["guarded_symbol"] for finding in payload["findings"]}
        self.assertEqual(symbols, {"borrow"}, payload)

    def test_inherited_address_guard_reaches_derived_function(self):
        source = """pragma solidity ^0.8.24;

abstract contract GuardBase {
    mapping(address => uint256) private lastBlock;

    modifier guarded(address user) {
        require(block.number > lastBlock[user]);
        _;
        lastBlock[user] = block.number;
    }
}

contract DerivedPool is GuardBase {
    uint256 public totalSupply;

    function mint(address user) external guarded(user) returns (uint256) {
        return totalSupply;
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "InheritedGuard.sol"
            path.write_text(source, encoding="utf-8")
            proc, payload = run_detect(path)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFinding(payload)
        symbols = {finding["guarded_symbol"] for finding in payload["findings"]}
        self.assertEqual(symbols, {"mint"}, payload)
        self.assertIn("address parameter", json.dumps(payload))

    def test_derived_modifier_override_shadows_base_guard(self):
        source = """pragma solidity ^0.8.24;

abstract contract GuardBase {
    mapping(address => uint256) private lastBlock;

    modifier guarded(address user) virtual {
        require(block.number > lastBlock[user]);
        _;
        lastBlock[user] = block.number;
    }
}

contract DerivedPool is GuardBase {
    uint256 public totalSupply;
    modifier guarded(address) override { _; }

    function mint(address user) external guarded(user) returns (uint256) {
        return totalSupply;
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "OverriddenGuard.sol"
            path.write_text(source, encoding="utf-8")
            proc, payload = run_detect(path)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNoFinding(payload)

    def test_empty_scan_is_error_status_not_all_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc, payload = run_detect(Path(tmp))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(payload["status"], "NO_SOLIDITY_FILES_FOUND", payload)
        self.assertEqual(payload["summary"]["severity"], "ERROR", payload)
        self.assertEqual(payload["summary"]["finding_count"], 0, payload)

    def test_findings_outrank_per_file_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            mixed = Path(tmp)
            (mixed / "Positive.sol").write_bytes(
                (POSITIVE / "tx_origin_shared_pool_price.sol").read_bytes()
            )
            (mixed / "Broken.sol").write_text(
                "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
            )
            proc, payload = run_detect(mixed)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFinding(payload)
        self.assertGreaterEqual(payload["summary"]["error_count"], 1)
        self.assertTrue(payload["errors"])

    def test_enforce_exits_one_on_high(self):
        proc, payload = run_detect(POSITIVE / "tx_origin_shared_pool_price.sol", extra_args=("--enforce",))
        self.assertEqual(proc.returncode, 1, payload)
        self.assertFinding(payload)


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(DetectTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        return 1
    completed = subprocess.run(
        [sys.executable, "-B", str(DETECT), "--human", str(ROOT / "fixtures")],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0 or "IDENTITY_KEYED_GUARD_ON_SHARED_INVARIANT" not in completed.stdout:
        print(f"FAIL: human fixture scan\n{completed.stdout}\n{completed.stderr}", file=sys.stderr)
        return 1
    print("PASS: human fixture scan")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
