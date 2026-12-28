import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path

SUPPORT_PATH = Path(__file__).with_name("test_gate.py")
SUPPORT_SPEC = importlib.util.spec_from_file_location("forge_check_test_support", SUPPORT_PATH)
if SUPPORT_SPEC is None or SUPPORT_SPEC.loader is None:
    raise RuntimeError("could not load test support")
support = importlib.util.module_from_spec(SUPPORT_SPEC)
SUPPORT_SPEC.loader.exec_module(support)
GATE = support.GATE
load_json = support.load_json
run_gate = support.run_gate
workflow_pin = support.workflow_pin
write = support.write


def source_with(call: str, declarations: str = "error Bad(uint256 a, uint256 b);") -> str:
    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract T {{
    {declarations}
    Vm vm;
    function test_revert() public {{
        vm.expectRevert(
            {call}
        );
    }}
}}
interface Vm {{
    function expectRevert(bytes calldata) external;
}}
"""


def first_finding(repo: Path, *args: str) -> dict:
    proc = run_gate(repo, "--json", *args)
    if proc.returncode != 0:
        raise AssertionError(proc.stdout + proc.stderr)
    report = load_json(proc)
    return report["findings"][0]


class ArityPrecisionTests(unittest.TestCase):
    def test_exact_arity_encode_with_selector_has_no_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(
                repo / "src/T.sol",
                source_with("abi.encodeWithSelector(Bad.selector, 1, 2)"),
            )
            proc = run_gate(repo, "--json", "--forge-version", "1.5.1")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertEqual(report["summary"]["finding_count"], 0)

    def test_excess_arity_with_affected_pin_is_high(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / ".github/workflows/test.yml", workflow_pin("v1.5.1"))
            write(
                repo / "src/T.sol",
                source_with("abi.encodeWithSelector(Bad.selector, 1, 2, 999)"),
            )
            finding = first_finding(repo)
            self.assertEqual(finding["id"], "EXR-001-ARITY_EXCESS")
            self.assertEqual(finding["severity"], "HIGH")

    def test_excess_arity_with_fixed_version_is_info(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(
                repo / "src/T.sol",
                source_with("abi.encodeWithSelector(Bad.selector, 1, 2, 999)"),
            )
            finding = first_finding(repo, "--forge-version", "1.8.3")
            self.assertEqual(finding["id"], "EXR-001-ARITY_EXCESS")
            self.assertEqual(finding["severity"], "INFO")

    def test_error_declared_only_under_lib_still_resolves(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / "lib/Errors.sol", "error LibOnly(uint256 a, uint256 b);\n")
            write(
                repo / "src/T.sol",
                source_with(
                    "abi.encodeWithSelector(LibOnly.selector, 1, 2)",
                    declarations="",
                ),
            )
            proc = run_gate(repo, "--json", "--forge-version", "1.5.1")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertEqual(report["summary"]["finding_count"], 0)

    def test_overloaded_error_name_mixed_candidates_is_medium(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(
                repo / "src/T.sol",
                source_with(
                    "abi.encodeWithSelector(Bad.selector, 1, 2)",
                    declarations=(
                        "error Bad(uint256 a);\n"
                        "    error Bad(uint256 a, uint256 b, uint256 c);"
                    ),
                ),
            )
            finding = first_finding(repo, "--forge-version", "1.5.1")
            self.assertEqual(finding["id"], "EXR-001-ARITY_AMBIGUOUS")
            self.assertEqual(finding["severity"], "MEDIUM")

    def test_unresolvable_selector_is_medium(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(
                repo / "src/T.sol",
                source_with("abi.encodeWithSelector(Unknown.selector, 1, 2, 3)"),
            )
            finding = first_finding(repo, "--forge-version", "1.5.1")
            self.assertEqual(finding["id"], "EXR-001-ARITY_UNRESOLVED")
            self.assertEqual(finding["status"], "ARITY_UNRESOLVED")
            self.assertEqual(finding["severity"], "MEDIUM")

    def test_encode_with_signature_excess_arity_is_high(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(
                repo / "src/T.sol",
                source_with('abi.encodeWithSignature("Bad(uint256,uint256)", 1, 2, 3)'),
            )
            finding = first_finding(repo, "--forge-version", "1.5.1")
            self.assertEqual(finding["id"], "EXR-001-ARITY_EXCESS")
            self.assertEqual(finding["severity"], "HIGH")

    def test_multiline_nested_tuple_param_counts_as_one_param(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(
                repo / "src/T.sol",
                source_with(
                    """abi.encodeWithSelector(
                Bad.selector,
                entries,
                amount,
                999
            )""",
                    declarations=(
                        "error Bad(\n"
                        "        (uint256,address)[] entries,\n"
                        "        uint256 amount\n"
                        "    );"
                    ),
                ),
            )
            finding = first_finding(repo, "--forge-version", "1.5.1")
            self.assertEqual(finding["id"], "EXR-001-ARITY_EXCESS")
            self.assertEqual(finding["severity"], "HIGH")

    def test_bytes_concat_trailing_bytes_is_exr_003_high(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(
                repo / "src/T.sol",
                source_with(
                    'bytes.concat(abi.encodeWithSelector(Bad.selector, 1, 2), hex"deadbeef")'
                ),
            )
            finding = first_finding(repo, "--forge-version", "1.5.1")
            self.assertEqual(finding["id"], "EXR-003-TRAILING_BYTES")
            self.assertEqual(finding["severity"], "HIGH")

    def test_abi_encode_packed_trailing_bytes_is_exr_003_high(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(
                repo / "src/T.sol",
                source_with(
                    'abi.encodePacked(abi.encodeWithSelector(Bad.selector, 1, 2), hex"deadbeef")'
                ),
            )
            finding = first_finding(repo, "--forge-version", "1.5.1")
            self.assertEqual(finding["id"], "EXR-003-TRAILING_BYTES")
            self.assertEqual(finding["severity"], "HIGH")

    def test_mutation_forcing_excess_flags_exact_arity_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mutant = tmp_path / "gate.py"
            shutil.copy2(GATE, mutant)
            text = mutant.read_text(encoding="utf-8")
            needle = "if all(passed_arg_count > count for count in declared_counts):"
            self.assertIn(needle, text)
            mutant.write_text(text.replace(needle, "if True:"), encoding="utf-8")

            repo = tmp_path / "repo"
            write(
                repo / "src/T.sol",
                source_with("abi.encodeWithSelector(Bad.selector, 1, 2)"),
            )
            proc = run_gate(repo, "--json", "--forge-version", "1.5.1", gate=mutant)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertEqual(report["findings"][0]["id"], "EXR-001-ARITY_EXCESS")
            self.assertEqual(report["findings"][0]["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main()
