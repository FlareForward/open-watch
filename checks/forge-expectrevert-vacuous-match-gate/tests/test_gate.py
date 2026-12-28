import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


DIR = Path(__file__).resolve().parent
GATE = DIR.parent / "check.py"


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def tree_hash(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        digest.update(rel.encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def run_gate(repo: Path, *args: str, gate: Path = GATE) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(gate), str(repo), *args],
        text=True,
        capture_output=True,
        check=False,
    )


def load_json(proc: subprocess.CompletedProcess) -> dict:
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(proc.stdout + proc.stderr) from exc


def risky_source() -> str:
    return """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract T {
    error E(uint256 a, uint256 b);
    Vm vm;
    function test_revert(uint256 a, uint256 b) public {
        vm.expectRevert(
            abi.encodeWithSelector(
                E.selector,
                a,
                b,
                999
            )
        );
    }
}
interface Vm {
    function expectRevert(bytes calldata) external;
}
"""


def selector_only_source() -> str:
    return """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract T {
    error E(uint256 a);
    Vm vm;
    function test_revert() public {
        vm.expectRevert(E.selector);
    }
}
interface Vm { function expectRevert(bytes4) external; }
"""


def workflow_pin(version: str) -> str:
    return f"""name: test
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: foundry-rs/foundry-toolchain@v1
        with:
          version: {version}
"""


class GateTests(unittest.TestCase):
    def test_positive_pin_multiline_expect_revert_is_high_and_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / ".github/workflows/test.yml", workflow_pin("v1.5.1"))
            write(repo / "src/T.sol", risky_source())
            proc = run_gate(repo, "--json", "--enforce")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertEqual(report["summary"]["status"], "FINDINGS_PRESENT")
            self.assertEqual(report["summary"]["high_count"], 1)
            self.assertEqual(report["findings"][0]["id"], "EXR-001-ARITY_EXCESS")
            self.assertEqual(report["findings"][0]["severity"], "HIGH")

    def test_negative_fixed_version_is_info_and_enforce_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / "src/T.sol", risky_source())
            proc = run_gate(repo, "--json", "--enforce", "--forge-version", "1.8.3")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertIn("NOT_AFFECTED_TOOLCHAIN_>=1.8.3", report["summary"]["statuses"])
            self.assertEqual(report["summary"]["high_count"], 0)
            self.assertEqual(report["findings"][0]["severity"], "INFO")

    def test_selector_only_expect_revert_is_not_exr_001(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / "src/T.sol", selector_only_source())
            proc = run_gate(repo, "--json", "--forge-version", "1.5.1")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertEqual(report["summary"]["finding_count"], 0)
            self.assertEqual(report["summary"]["status"], "NO_FINDINGS")

    def test_lib_is_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / "lib/Bad.sol", risky_source())
            write(repo / "src/T.sol", selector_only_source())
            proc = run_gate(repo, "--json", "--forge-version", "1.5.1")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertEqual(report["summary"]["files_scanned"], 1)
            self.assertEqual(report["summary"]["finding_count"], 0)

    def test_empty_repo_is_error_even_without_enforce(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            proc = run_gate(repo, "--json", "--forge-version", "1.8.3")
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertIn("NO_FOUNDRY_TEST_FILES_SCANNED", report["summary"]["statuses"])
            self.assertEqual(report["errors"], ["no Foundry test files found"])
            self.assertGreaterEqual(report["summary"]["error_count"], 1)

    def test_unparseable_pin_is_named_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / ".github/workflows/test.yml", workflow_pin("nightly"))
            write(repo / "src/T.sol", selector_only_source())
            proc = run_gate(repo, "--json", "--enforce")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertIn("TOOLCHAIN_VERSION_UNPARSEABLE", report["summary"]["statuses"])

    def test_workflow_unrelated_version_is_not_collected_as_foundry_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(
                repo / ".github/workflows/test.yml",
                """name: test
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
        with:
          version: 20
      - uses: foundry-rs/foundry-toolchain@v1
        with:
          version: v1.8.3
""",
            )
            write(repo / "src/T.sol", selector_only_source())
            proc = run_gate(repo, "--json", "--enforce")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            sources = report["summary"]["toolchain_sources"]
            self.assertEqual(len(sources), 1)
            self.assertEqual(sources[0]["raw"], "v1.8.3")
            self.assertEqual(sources[0]["status"], "FIXED")

    def test_unpublished_1_8_2_pin_is_named_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / ".github/workflows/test.yml", workflow_pin("1.8.2"))
            write(repo / "src/T.sol", selector_only_source())
            proc = run_gate(repo, "--json", "--enforce")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertIn("TOOLCHAIN_UNPUBLISHED_1_8_2", report["summary"]["statuses"])
            self.assertEqual(report["summary"]["status_severity"], "HIGH")

    def test_ci_pin_beats_fixed_version_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / ".github/workflows/test.yml", workflow_pin("v1.5.1"))
            write(repo / "src/T.sol", risky_source())
            proc = run_gate(repo, "--json", "--forge-version", "1.8.3")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertEqual(report["summary"]["high_count"], 1)
            self.assertEqual(report["findings"][0]["severity"], "HIGH")

    def test_human_summary_repeated_byte_identically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / ".github/workflows/test.yml", workflow_pin("v1.5.1"))
            write(repo / "src/T.sol", risky_source())
            proc = run_gate(repo, "--human")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            marker = "=== SUMMARY ===\n"
            end_marker = "\n=== /SUMMARY ==="
            starts = [i for i in range(len(proc.stdout)) if proc.stdout.startswith(marker, i)]
            self.assertEqual(len(starts), 2, proc.stdout)
            blocks = []
            for start in starts:
                end = proc.stdout.index(end_marker, start) + len(end_marker)
                blocks.append(proc.stdout[start:end])
            self.assertEqual(blocks[0], blocks[1])

    def test_scan_is_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / ".github/workflows/test.yml", workflow_pin("v1.5.1"))
            write(repo / "src/T.sol", risky_source())
            before = tree_hash(repo)
            proc = run_gate(repo, "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            after = tree_hash(repo)
            self.assertEqual(before, after)

    def test_mutation_version_comparison_defeat_removes_positive_high(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mutant = tmp_path / "gate.py"
            shutil.copy2(GATE, mutant)
            text = mutant.read_text(encoding="utf-8")
            self.assertIn("FIXED_VERSION = (1, 8, 3)", text)
            mutant.write_text(
                text.replace("FIXED_VERSION = (1, 8, 3)", "FIXED_VERSION = (0, 0, 0)"),
                encoding="utf-8",
            )
            repo = tmp_path / "repo"
            write(repo / ".github/workflows/test.yml", workflow_pin("v1.5.1"))
            write(repo / "src/T.sol", risky_source())
            proc = run_gate(repo, "--json", gate=mutant)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertNotEqual(report["summary"]["high_count"], 1)
            self.assertNotEqual(report["findings"][0]["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main()
