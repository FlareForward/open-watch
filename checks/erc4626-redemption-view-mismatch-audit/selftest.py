#!/usr/bin/env python3
"""Hermetic behavioral selftest for the detector."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path


HERE = Path(__file__).resolve().parent
DETECTOR = HERE / "check.py"
FIXTURES = HERE / "fixtures"
RULE_ID = "ERC4626-REDEMPTION-VIEW-MISMATCH"
MINIMAL_ENV = {"PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"}


class Failure(Exception):
    pass


def check(condition: bool, message: str) -> None:
    if not condition:
        raise Failure(message)


def invoke(path: Path, *flags: str) -> tuple[int, dict[str, object]]:
    environment = dict(os.environ)
    environment.pop("HOME", None)
    completed = subprocess.run(
        [sys.executable, "-I", str(DETECTOR), *flags, str(path)],
        cwd="/",
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=8,
        check=False,
    )
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise Failure(
            f"{path.name}: invalid JSON (exit={completed.returncode}): "
            f"{completed.stdout!r} stderr={completed.stderr!r}"
        ) from error
    return completed.returncode, payload


def assert_result(path: Path, findings: int, unknowns: int = 0) -> None:
    status, payload = invoke(path)
    summary = payload.get("summary", {})
    actual_findings = summary.get("finding_count")
    actual_unknowns = summary.get("unknown_count")
    check(
        status == 0,
        f"{path.name}: expected default exit 0, got {status}; payload={payload}",
    )
    check(
        actual_findings == findings and actual_unknowns == unknowns,
        f"{path.name}: expected findings={findings}, unknowns={unknowns}; "
        f"got findings={actual_findings}, unknowns={actual_unknowns}; payload={payload}",
    )
    check(payload.get("assessment") == "lexical screen, not proof", f"{path.name}: honesty label missing")
    expected_label = "FINDINGS_PRESENT" if findings else ("UNKNOWN_ONLY" if unknowns else "CLEAN")
    check(payload.get("status") == expected_label, f"{path.name}: expected status {expected_label}")
    for finding in payload.get("findings", []):
        check(finding.get("rule_id") == RULE_ID, f"{path.name}: wrong rule id")
        check(finding.get("severity") == "MEDIUM", f"{path.name}: wrong severity")
        check(finding.get("file") == str(path.resolve()), f"{path.name}: wrong file")
        check(isinstance(finding.get("line"), int) and finding["line"] > 0, f"{path.name}: missing line")
        check("lexical screen, not proof" in finding.get("message", ""), f"{path.name}: finding honesty missing")
    for unknown in payload.get("unknowns", []):
        check(unknown.get("status") == "UNKNOWN", f"{path.name}: UNKNOWN status missing")
        check(unknown.get("severity") is None, f"{path.name}: UNKNOWN must not guess severity")
        check("lexical screen, not proof" in unknown.get("message", ""), f"{path.name}: unknown honesty missing")
    print(f"PASS {path.relative_to(HERE)} findings={findings} unknowns={unknowns}")


def test_fixtures() -> None:
    positive = sorted((FIXTURES / "positive").glob("*.sol"))
    negative = sorted((FIXTURES / "negative").glob("*.sol"))
    unknown = sorted((FIXTURES / "unknown").glob("*.sol"))
    check(len(positive) >= 4, f"need at least 4 positive fixtures, found {len(positive)}")
    check(len(negative) >= 6, f"need at least 6 negative fixtures, found {len(negative)}")
    check(len(positive) == 5, f"fixture manifest drift: expected 5 positives, found {len(positive)}")
    check(len(negative) == 8, f"fixture manifest drift: expected 8 negatives, found {len(negative)}")
    check(len(unknown) == 2, f"fixture manifest drift: expected 2 UNKNOWN controls, found {len(unknown)}")
    for path in positive:
        assert_result(path, 1, 0)
    for path in negative:
        assert_result(path, 0, 0)
    for path in unknown:
        assert_result(path, 0, 1)


def test_mutation_proof() -> None:
    original = FIXTURES / "mutation" / "PreviewRedeemOriginal.sol"
    mutant = FIXTURES / "mutation" / "ConvertToAssetsMutant.sol"
    original_text = original.read_text(encoding="utf-8")
    mutant_text = mutant.read_text(encoding="utf-8")
    transformed = original_text.replace(
        "return vault.previewRedeem(shares);",
        "return vault.convertToAssets(shares);",
    )
    check(transformed == mutant_text, "mutation pair differs by more than previewRedeem -> convertToAssets")
    check(original_text.count("return vault.previewRedeem(shares);") == 1, "mutation source is ambiguous")
    assert_result(original, 0, 0)
    assert_result(mutant, 1, 0)
    print("PASS mutation flips clean control to one finding")


def test_directory_mode() -> None:
    status, payload = invoke(FIXTURES / "positive")
    check(status == 0, f"positive directory: expected default exit 0, got {status}")
    check(payload["summary"]["files_scanned"] == 5, "positive directory did not scan all fixtures")
    check(payload["summary"]["finding_count"] == 5, "positive directory should have exactly five findings")
    check(payload["summary"]["unknown_count"] == 0, "positive directory should not be UNKNOWN")
    enforced, _ = invoke(FIXTURES / "positive", "--enforce")
    check(enforced == 2, f"positive directory: expected enforce exit 2, got {enforced}")
    print("PASS directory scan deterministic count=5 and enforce exit=2")


def test_input_errors() -> None:
    missing = FIXTURES / "does-not-exist.sol"
    status, payload = invoke(missing)
    check(status == 0, f"missing input: expected default exit 0, got {status}")
    check(payload["summary"]["files_scanned"] == 0, "missing input should not count as scanned")
    check(payload["summary"]["error_count"] == 1, "missing input should report exactly one error")
    check(payload["errors"][0]["error"] == "input path does not exist", "missing input error is unclear")
    check(payload["status"] == "SCAN_ERROR", "missing input status is not SCAN_ERROR")
    enforced, _ = invoke(missing, "--enforce")
    check(enforced == 1, f"missing input: expected enforce exit 1, got {enforced}")
    print("PASS missing input reports SCAN_ERROR and enforce exit=1")


def test_detector_shape_and_safety() -> None:
    source = DETECTOR.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(DETECTOR))
    function_names = {node.name for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    required = {
        "extract_functions",
        "find_matching",
        "evaluate_expression",
        "analyze_function",
        "build_summaries",
        "scan_file",
    }
    check(required <= function_names, f"missing structural analysis functions: {sorted(required - function_names)}")
    forbidden_imports = {"socket", "urllib", "http", "requests", "ftplib", "subprocess", "shutil"}
    forbidden_calls = {"eval", "exec", "compile", "__import__", "open"}
    forbidden_attrs = {
        "write_text",
        "write_bytes",
        "unlink",
        "rename",
        "replace",
        "rmdir",
        "mkdir",
        "system",
        "popen",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                check(alias.name.split(".", 1)[0] not in forbidden_imports, f"forbidden import: {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            check((node.module or "").split(".", 1)[0] not in forbidden_imports, f"forbidden import: {node.module}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                check(node.func.id not in forbidden_calls, f"forbidden call: {node.func.id}")
            elif isinstance(node.func, ast.Attribute):
                check(node.func.attr not in forbidden_attrs, f"forbidden method: {node.func.attr}")
    check("contract_name" not in source and "variable_name" not in source, "name allowlist marker found")
    print("PASS detector is read-only stdlib structural analysis")


VULNERABLE_CONTRACT = """
    pragma solidity ^0.8.24;

    interface IERC4626Like {
        function balanceOf(address) external view returns (uint256);
        function convertToAssets(uint256) external view returns (uint256);
        function previewRedeem(uint256) external view returns (uint256);
    }

    contract VulnerableAdapter {
        IERC4626Like internal vault;

        function totalAssets() external view returns (uint256) {
            return vault.convertToAssets(vault.balanceOf(address(this)));
        }
    }
"""

HELPER_WITH_THREE_CALLERS = """
    pragma solidity ^0.8.24;

    interface IERC4626Like {
        function balanceOf(address) external view returns (uint256);
        function convertToAssets(uint256) external view returns (uint256);
        function previewRedeem(uint256) external view returns (uint256);
    }

    contract SharedHelperAdapter {
        IERC4626Like internal vault;

        function _totalAssets() internal view returns (uint256) {
            return vault.convertToAssets(vault.balanceOf(address(this)));
        }

        function totalAssets() external view returns (uint256) { return _totalAssets(); }
        function nav() external view returns (uint256) { return _totalAssets(); }
        function portfolioValue() external view returns (uint256) { return _totalAssets(); }
    }
"""

TWO_CONVERSIONS_ONE_LINE = """
    pragma solidity ^0.8.24;

    interface IERC4626Like {
        function balanceOf(address) external view returns (uint256);
        function convertToAssets(uint256) external view returns (uint256);
        function previewRedeem(uint256) external view returns (uint256);
    }

    contract TwoVaultAdapter {
        IERC4626Like internal vaultA;
        IERC4626Like internal vaultB;

        function totalAssets() external view returns (uint256) {
            return vaultA.convertToAssets(vaultA.balanceOf(address(this))) + vaultB.convertToAssets(vaultB.balanceOf(address(this)));
        }
    }
"""

SAME_SIGNATURE_DIFFERENT_CONTRACTS = """
    pragma solidity ^0.8.24;

    interface IERC4626Like {
        function balanceOf(address) external view returns (uint256);
        function convertToAssets(uint256) external view returns (uint256);
        function previewRedeem(uint256) external view returns (uint256);
    }

    contract VulnerableAdapter {
        IERC4626Like internal vault;

        function totalAssets() external view returns (uint256) {
            return vault.convertToAssets(vault.balanceOf(address(this)));
        }
    }

    contract SafeAdapter {
        IERC4626Like internal vault;

        function totalAssets() external view returns (uint256) {
            return vault.previewRedeem(vault.balanceOf(address(this)));
        }
    }
"""

INHERITED_HELPER = """
    pragma solidity ^0.8.24;

    interface IERC4626Like {
        function balanceOf(address) external view returns (uint256);
        function convertToAssets(uint256) external view returns (uint256);
    }

    abstract contract BaseAdapter {
        IERC4626Like internal vault;

        function _quote() internal view returns (uint256) {
            return vault.convertToAssets(vault.balanceOf(address(this)));
        }
    }

    contract DerivedAdapter is BaseAdapter {
        function totalAssets() external view returns (uint256) {
            return _quote();
        }
    }
"""


class ScanRootRegressionTests(unittest.TestCase):
    def invoke(self, path: Path) -> tuple[int, dict[str, object]]:
        completed = subprocess.run(
            [sys.executable, "-I", str(DETECTOR), "--enforce", "--compact", str(path)],
            cwd="/",
            env=MINIMAL_ENV,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=8,
            check=False,
        )
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError:
            self.fail(
                f"invalid detector JSON (exit={completed.returncode}): "
                f"stdout={completed.stdout!r} stderr={completed.stderr!r}"
            )
        return completed.returncode, payload

    @staticmethod
    def write_contract(path: Path, source: str = VULNERABLE_CONTRACT) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(source).lstrip(), encoding="utf-8")

    def test_named_lib_dependency_root_is_scanned_and_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            scan_root = Path(temporary) / "lib" / "dep"
            self.write_contract(scan_root / "Adapter.sol")
            status, payload = self.invoke(scan_root)
        self.assertEqual(status, 2, payload)
        self.assertEqual(payload["summary"]["files_scanned"], 1)
        self.assertEqual(payload["summary"]["finding_count"], 1)
        self.assertEqual(payload["summary"]["error_count"], 0)

    def test_nested_lib_below_scan_root_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            scan_root = Path(temporary) / "project"
            self.write_contract(scan_root / "Safe.sol", "pragma solidity ^0.8.24; contract Safe {}\n")
            self.write_contract(scan_root / "lib" / "NestedVulnerable.sol")
            status, payload = self.invoke(scan_root)
        self.assertEqual(status, 0, payload)
        self.assertEqual(payload["summary"]["files_scanned"], 1)
        self.assertEqual(payload["summary"]["finding_count"], 0)
        self.assertEqual(payload["summary"]["error_count"], 0)

    def test_empty_directory_reports_named_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            scan_root = Path(temporary) / "empty"
            scan_root.mkdir()
            status, payload = self.invoke(scan_root)
        self.assertEqual(status, 1, payload)
        self.assertEqual(payload["status"], "SCAN_ERROR")
        self.assertEqual(payload["summary"]["files_scanned"], 0)
        self.assertEqual(payload["summary"]["error_count"], 1)
        self.assertEqual(payload["errors"][0]["status"], "ERROR")
        self.assertEqual(payload["errors"][0]["code"], "NO_FILES_SCANNED")

    def test_shared_helper_is_one_finding_with_three_callers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            contract = Path(temporary) / "SharedHelperAdapter.sol"
            self.write_contract(contract, HELPER_WITH_THREE_CALLERS)
            status, payload = self.invoke(contract)
        self.assertEqual(status, 2, payload)
        self.assertEqual(payload["summary"]["finding_count"], 1)
        self.assertEqual(payload["findings"][0]["callers"], ["nav", "portfolioValue", "totalAssets"])

    def test_two_conversions_on_one_line_remain_distinct(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            contract = Path(temporary) / "TwoVaultAdapter.sol"
            self.write_contract(contract, TWO_CONVERSIONS_ONE_LINE)
            status, payload = self.invoke(contract)
        self.assertEqual(status, 2, payload)
        self.assertEqual(payload["summary"]["finding_count"], 2)
        evidence = {finding["evidence"] for finding in payload["findings"]}
        self.assertTrue(any("vaultA.convertToAssets" in item for item in evidence))
        self.assertTrue(any("vaultB.convertToAssets" in item for item in evidence))
        self.assertEqual({tuple(item["callers"]) for item in payload["findings"]}, {("totalAssets",)})

    def test_same_signature_in_two_contracts_keeps_vulnerable_result(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            contract = Path(temporary) / "TwoAdapters.sol"
            self.write_contract(contract, SAME_SIGNATURE_DIFFERENT_CONTRACTS)
            status, payload = self.invoke(contract)
        self.assertEqual(status, 2, payload)
        self.assertEqual(payload["summary"]["finding_count"], 1)
        self.assertEqual(payload["findings"][0]["callers"], ["totalAssets"])

    def test_inherited_helper_summary_reaches_derived_reporter(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            contract = Path(temporary) / "InheritedAdapter.sol"
            self.write_contract(contract, INHERITED_HELPER)
            status, payload = self.invoke(contract)
        self.assertEqual(status, 2, payload)
        self.assertEqual(payload["summary"]["finding_count"], 1)
        self.assertEqual(payload["findings"][0]["callers"], ["totalAssets"])


def main() -> int:
    started = time.monotonic()
    try:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ScanRootRegressionTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        check(result.wasSuccessful(), "scan-root regression tests failed")
        test_detector_shape_and_safety()
        test_fixtures()
        test_mutation_proof()
        test_directory_mode()
        test_input_errors()
        elapsed = time.monotonic() - started
        check(elapsed < 100, f"selftest exceeded 100 seconds: {elapsed:.2f}s")
    except Failure as error:
        print(f"SELFTEST FAIL: {error}", file=sys.stderr)
        return 1
    print(f"SELFTEST PASS ({elapsed:.2f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
