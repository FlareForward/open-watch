#!/usr/bin/env python3
"""Self-test for the transfer-hook reserve desync check."""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
CHECK = HERE / "check.py"
PATTERNS = HERE / "patterns.json"
FIXTURES = HERE / "fixtures"
VULNERABLE = FIXTURES / "Vulnerable.sol"
SAFE = FIXTURES / "Safe.sol"
PAIR_BURN_SYNC = FIXTURES / "PairBurnSync.sol"


class Failure(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Failure(message)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_check(target: Path, check_path: Path = CHECK) -> tuple[subprocess.CompletedProcess[str], dict]:
    completed = subprocess.run(
        [sys.executable, "-B", str(check_path), str(target)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise Failure(
            f"invalid JSON for {target.name}: exit={completed.returncode} "
            f"stdout={completed.stdout!r} stderr={completed.stderr!r}"
        ) from exc
    require(not payload.get("errors"), f"scan error for {target.name}: {payload.get('errors')}")
    return completed, payload


def invariant_findings(payload: dict, number: int) -> list[dict]:
    return [item for item in payload.get("findings", []) if item.get("invariant") == number]


def write_mutated_check(source_path: Path, destination: Path, function_name: str) -> None:
    source = source_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(source_path))
    target: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == function_name:
            target = node
            break
    require(target is not None and bool(target.body), f"mutation site not found: {function_name}")
    assert target is not None
    first = target.body[0]
    insert_index = first.lineno - 1
    if (
        isinstance(first, ast.Expr)
        and isinstance(first.value, ast.Constant)
        and isinstance(first.value.value, str)
    ):
        insert_index = first.end_lineno or first.lineno
    lines = source.splitlines(keepends=True)
    body_line = lines[first.lineno - 1]
    indent = body_line[: len(body_line) - len(body_line.lstrip())]
    injection = [
        f"{indent}# Mutation proof for {function_name}\n",
        f"{indent}return None\n",
    ]
    mutated = "".join(lines[:insert_index] + injection + lines[insert_index:])
    compile(mutated, str(destination), "exec")
    destination.write_text(mutated, encoding="utf-8")


def check_patterns() -> None:
    data = json.loads(PATTERNS.read_text(encoding="utf-8"))
    heuristics = data.get("heuristics")
    require(isinstance(heuristics, list), "patterns lacks heuristics[]")
    require(len(heuristics) >= 11, f"expected at least 11 heuristics, found {len(heuristics)}")
    invariants = {item.get("invariant") for item in heuristics if isinstance(item, dict)}
    require({1, 2, 3, 4, 5} <= invariants, f"expected invariants 1-5, found {sorted(invariants)}")
    required = {"id", "invariant", "regex_or_heuristic", "severity", "why"}
    for item in heuristics:
        require(isinstance(item, dict) and required <= item.keys(), f"incomplete heuristic: {item}")
    print(f"PASS: heuristics parse count={len(heuristics)} invariants={sorted(invariants)}")


def check_fixtures() -> tuple[int, int]:
    _, vulnerable = run_check(VULNERABLE)
    highs = [
        item
        for item in vulnerable["findings"]
        if item.get("severity") in {"high", "critical"}
        and item.get("class") == "transfer-hook-reserve-desync"
    ]
    require(bool(highs), "Vulnerable.sol did not produce a high finding")
    require(vulnerable["schema"] == "openwatch.findings.v1", "wrong schema")
    require(vulnerable["status"] == "review-needed", "finding status is not review-needed")
    print(f"PASS: Vulnerable.sol high_findings={len(highs)}")

    _, safe = run_check(SAFE)
    unsafe = [item for item in safe["findings"] if item.get("severity") in {"high", "critical"}]
    require(not unsafe, f"Safe.sol produced high findings: {unsafe}")
    require(not invariant_findings(safe, 5), "Safe.sol produced an invariant 5 finding")
    print("PASS: Safe.sol has no high or invariant 5 findings")

    _, pair = run_check(PAIR_BURN_SYNC)
    inv5 = [item for item in invariant_findings(pair, 5) if item.get("severity") == "high"]
    require(len(inv5) >= 3, f"PairBurnSync.sol expected at least 3 invariant 5 findings, got {len(inv5)}")
    require(
        not any("Function _" in item.get("title", "") for item in inv5),
        f"internal helpers were reported as entry points: {inv5}",
    )
    for marker in ("onlyTradeRouter", "onlySniperManager", "_burnPairBalanceAndSync"):
        require(any(marker in item.get("evidence", "") for item in inv5), f"missing marker {marker}")
    print(f"PASS: PairBurnSync.sol invariant5_high_findings={len(inv5)}")
    return len(vulnerable["findings"]), len(inv5)


def check_mutations(baseline_total: int, baseline_inv5: int) -> None:
    original_digest = digest(CHECK)
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        first = root / "no-findings.py"
        write_mutated_check(CHECK, first, "add_finding")
        _, payload = run_check(VULNERABLE, first)
        mutated_total = len(payload["findings"])
        require(mutated_total != baseline_total, "finding-emission mutation did not change the result")
        print(f"PASS: add_finding mutation bites baseline={baseline_total} mutated={mutated_total}")

        second = root / "no-invariant-five.py"
        write_mutated_check(CHECK, second, "add_pair_burn_sync_finding")
        _, payload = run_check(PAIR_BURN_SYNC, second)
        mutated_inv5 = len(invariant_findings(payload, 5))
        require(baseline_inv5 >= 3 and mutated_inv5 == 0, f"invariant 5 mutation was inert: {mutated_inv5}")
        print(f"PASS: invariant 5 mutation bites baseline={baseline_inv5} mutated={mutated_inv5}")
    require(digest(CHECK) == original_digest, "check.py changed during mutation proofs")


def check_generalization() -> None:
    variant = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract VariantTransferHookReserveDesync {
    address public owner;
    address public lpToken;
    address public constant grave = 0x000000000000000000000000000000000000dEaD;
    uint256 public mult;
    mapping(address => uint256) public balanceOf;

    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }
    function setMult(uint256 next) external onlyOwner { mult = next; }
    function _afterTokenTransfer(address from, address to, uint256 amount) internal {
        if (from == lpToken && to == grave) { _burn(lpToken, amount * mult); }
    }
    function _burn(address from, uint256 amount) internal { balanceOf[from] -= amount; }
}
"""
    benign = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract ParentToken {
    function _update(address from, address to, uint256 amount) internal virtual {}
}
contract PlainToken is ParentToken {
    function _update(address from, address to, uint256 amount) internal override {
        super._update(from, to, amount);
    }
}
"""
    cross_contract = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IPair { function sync() external; }

contract SafeSync {
    address public pair;
    string internal constant MARK = "}";
    function settle(address account, uint256 amount) external {
        _burn(account, amount);
        IPair(pair).sync();
    }
    function _burn(address, uint256) internal {}
}

contract UnrelatedDebit {
    string internal constant MARK = "}";
    mapping(address => uint256) internal balances;
    function _burn(address account, uint256 amount) internal {
        balances[account] -= amount;
    }
}
"""
    multiline_comment = """pragma solidity ^0.8.24;
interface IPairLines { function sync() external; }
contract CommentLines {
    address public pair;
    mapping(address => uint256) internal balances;
    /* This comment spans
       more than one
       source line. */
    function burn(address account, uint256 amount) external {
        balances[account] -= amount;
        IPairLines(pair).sync();
    }
}
"""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        variant_path = root / "Variant.sol"
        variant_path.write_text(variant, encoding="utf-8")
        _, payload = run_check(variant_path)
        highs = [item for item in payload["findings"] if item.get("severity") in {"high", "critical"}]
        require(bool(highs), "generalization variant did not produce a high finding")
        print(f"PASS: generalized variant high_findings={len(highs)}")

        benign_path = root / "Plain.sol"
        benign_path.write_text(benign, encoding="utf-8")
        _, payload = run_check(benign_path)
        highs = [item for item in payload["findings"] if item.get("severity") in {"high", "critical"}]
        require(not highs, f"plain update produced high findings: {highs}")
        print("PASS: plain update has no high findings")

        cross_contract_path = root / "CrossContract.sol"
        cross_contract_path.write_text(cross_contract, encoding="utf-8")
        _, payload = run_check(cross_contract_path)
        require(
            not invariant_findings(payload, 5),
            f"helper resolution crossed contract boundaries: {payload['findings']}",
        )
        print("PASS: helper resolution stays inside its contract")

        comment_path = root / "CommentLines.sol"
        comment_path.write_text(multiline_comment, encoding="utf-8")
        _, payload = run_check(comment_path)
        expected_line = next(
            number
            for number, line in enumerate(multiline_comment.splitlines(), 1)
            if "function burn" in line
        )
        lines = [item["line"] for item in invariant_findings(payload, 5)]
        require(lines == [expected_line], f"multiline comment shifted line numbers: {lines}")
        print("PASS: multiline comments preserve finding line numbers")

        empty = root / "empty"
        empty.mkdir()
        completed = subprocess.run(
            [sys.executable, "-B", str(CHECK), str(empty)],
            capture_output=True,
            text=True,
            check=False,
        )
        payload = json.loads(completed.stdout)
        require(payload["status"] == "error" and completed.returncode != 0, "empty folder is not an error")
        print("PASS: empty folder is an error")


def check_read_only_shape() -> None:
    tree = ast.parse(CHECK.read_text(encoding="utf-8"), filename=str(CHECK))
    network_modules = {"socket", "urllib", "http", "requests", "ftplib"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                require(alias.name.split(".", 1)[0] not in network_modules, f"network import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            require((node.module or "").split(".", 1)[0] not in network_modules, f"network import {node.module}")
    print("PASS: no network imports in check.py")


def main() -> int:
    required = (CHECK, PATTERNS, VULNERABLE, SAFE, PAIR_BURN_SYNC)
    try:
        require(all(path.is_file() for path in required), "required check files are missing")
        before = {path: digest(path) for path in (VULNERABLE, SAFE, PAIR_BURN_SYNC)}
        check_patterns()
        baseline_total, baseline_inv5 = check_fixtures()
        check_mutations(baseline_total, baseline_inv5)
        check_generalization()
        check_read_only_shape()
        require(
            all(digest(path) == before[path] for path in before),
            "a fixture changed during the selftest",
        )
        print("PASS: fixtures unchanged")
    except (Failure, OSError, subprocess.SubprocessError) as exc:
        print(f"SELFTEST FAIL: {exc}", file=sys.stderr)
        return 1
    print("SELFTEST PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
