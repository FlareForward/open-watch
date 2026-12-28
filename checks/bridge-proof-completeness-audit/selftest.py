#!/usr/bin/env python3
"""Self-test for the bridge proof completeness check."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
CHECK = ROOT / "check.py"
PATTERNS = ROOT / "patterns" / "proof-completeness-antipatterns.json"
FIXTURES = ROOT / "fixtures"
failures = 0


def run(target: Path) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(CHECK), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.returncode, json.loads(completed.stdout)


def run_human(target: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(CHECK), "--human", str(target)],
        capture_output=True,
        text=True,
        check=False,
    )


def cell(name: str, assertion: Callable[[], None]) -> None:
    global failures
    try:
        assertion()
    except (AssertionError, OSError, ValueError) as exc:
        failures += 1
        print(f"FAIL: {name}: {exc}")
    else:
        print(f"PASS: {name}")


def patterns_cell() -> None:
    patterns = json.loads(PATTERNS.read_text(encoding="utf-8"))["patterns"]
    classes = {item["class"] for item in patterns}
    required = {
        "proof_param_unverified",
        "verify_return_ignored",
        "missing_source_root_binding",
        "incomplete_preimage",
        "proof_optional_codepath",
        "replay_nonce_absent",
        "attestation_struct_trusted_without_verify",
    }
    assert len(patterns) >= 14 and len(classes) >= 5
    assert required <= {item["id"] for item in patterns}


def fixtures_cell() -> None:
    vulnerable_code, vulnerable = run(FIXTURES / "Vulnerable.sol")
    safe_code, safe = run(FIXTURES / "Safe.sol")
    assert vulnerable_code == 1 and vulnerable["status"] == "FINDINGS"
    assert vulnerable["schema"] == "openwatch.findings.v1"
    assert "proof_param_unverified" in {item["id"] for item in vulnerable["findings"]}
    assert len({item["class"] for item in vulnerable["findings"]}) >= 3
    assert safe_code == 0 and safe["status"] == "CLEAN" and not safe["findings"]


def generalized_cell() -> None:
    source = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Generalized {
    function redeem(bytes calldata witnessBlob, address payable beneficiary, uint256 quantity, uint256 sequence) external {
        bytes32 digest = keccak256(abi.encode(beneficiary, quantity));
        digest;
        witnessBlob;
        sequence;
        beneficiary.transfer(quantity);
    }
}
"""
    with tempfile.TemporaryDirectory(prefix="bridge-generalized-") as tmp:
        target = Path(tmp) / "Generalized.sol"
        target.write_text(source, encoding="utf-8")
        code, report = run(target)
    assert code == 1
    assert "proof_param_unverified" in {item["id"] for item in report["findings"]}


def keeper_without_proofs_cell() -> None:
    code, report = run(FIXTURES / "KeeperWithoutProofs.sol")
    assert code == 0
    assert report["status"] == "CLEAN"
    assert report["findings"] == []


def no_network_cell() -> None:
    source = CHECK.read_text(encoding="utf-8")
    for token in ("socket", "urllib", "requests", "http.client", "ftplib"):
        assert token not in source


def readonly_cell() -> None:
    paths = [FIXTURES / "Vulnerable.sol", FIXTURES / "Safe.sol"]
    before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
    for path in paths:
        run(path)
    after = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
    assert before == after


def empty_cell() -> None:
    with tempfile.TemporaryDirectory(prefix="bridge-empty-") as tmp:
        code, report = run(Path(tmp))
    assert code == 2
    assert report["status"] == "ERROR"
    assert report["errors"] == ["no Solidity files found"]


def human_cell() -> None:
    completed = run_human(FIXTURES / "Vulnerable.sol")
    assert completed.returncode == 1
    assert completed.stdout.startswith("VERDICT: FINDINGS\n")


cell("pattern catalog has the required coverage", patterns_cell)
cell("vulnerable and safe fixtures are distinguished", fixtures_cell)
cell("generalized proof parameter reaches the sink", generalized_cell)
cell("keeper execution without proof vocabulary is clean", keeper_without_proofs_cell)
cell("source has no network-capable import", no_network_cell)
cell("fixture bytes remain unchanged", readonly_cell)
cell("empty target is an error", empty_cell)
cell("human output remains available", human_cell)
raise SystemExit(1 if failures else 0)
