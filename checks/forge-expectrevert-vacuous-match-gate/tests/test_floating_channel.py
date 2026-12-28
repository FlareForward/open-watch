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
risky_source = support.risky_source
run_gate = support.run_gate
selector_only_source = support.selector_only_source
workflow_pin = support.workflow_pin
write = support.write


class FloatingChannelTests(unittest.TestCase):
    def test_stable_workflow_pin_is_floating_channel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / ".github/workflows/test.yml", workflow_pin("stable"))
            write(repo / "src/T.sol", selector_only_source())

            proc = run_gate(repo, "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertIn("TOOLCHAIN_FLOATING_CHANNEL", report["summary"]["statuses"])
            self.assertNotIn("TOOLCHAIN_VERSION_UNPARSEABLE", report["summary"]["statuses"])
            self.assertEqual(report["summary"]["status"], "TOOLCHAIN_FLOATING_CHANNEL")
            self.assertEqual(report["summary"]["status_severity"], "ERROR")
            self.assertEqual(report["summary"]["toolchain_sources"][0]["status"], "FLOATING_CHANNEL")
            self.assertEqual(report["summary"]["toolchain_sources"][0]["file"], ".github/workflows/test.yml")
            self.assertEqual(report["summary"]["toolchain_sources"][0]["line"], 9)

    def test_quoted_latest_workflow_pin_is_floating_channel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / ".github/workflows/test.yml", workflow_pin("'latest'"))
            write(repo / "src/T.sol", selector_only_source())

            proc = run_gate(repo, "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertIn("TOOLCHAIN_FLOATING_CHANNEL", report["summary"]["statuses"])
            self.assertNotIn("TOOLCHAIN_VERSION_UNPARSEABLE", report["summary"]["statuses"])
            self.assertEqual(report["summary"]["toolchain_sources"][0]["status"], "FLOATING_CHANNEL")
            self.assertEqual(report["summary"]["toolchain_sources"][0]["raw"], "latest")

    def test_garbage_workflow_pin_stays_unparseable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / ".github/workflows/test.yml", workflow_pin("banana"))
            write(repo / "src/T.sol", selector_only_source())

            proc = run_gate(repo, "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertIn("TOOLCHAIN_VERSION_UNPARSEABLE", report["summary"]["statuses"])
            self.assertNotIn("TOOLCHAIN_FLOATING_CHANNEL", report["summary"]["statuses"])
            self.assertEqual(report["summary"]["toolchain_sources"][0]["status"], "UNPARSEABLE")

    def test_stable_pin_with_excess_arity_blocks_enforce(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            write(repo / ".github/workflows/test.yml", workflow_pin("stable"))
            write(repo / "src/T.sol", risky_source())

            proc = run_gate(repo, "--json", "--enforce")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertIn("TOOLCHAIN_FLOATING_CHANNEL", report["summary"]["statuses"])
            self.assertEqual(report["findings"][0]["id"], "EXR-001-ARITY_EXCESS")
            self.assertEqual(report["findings"][0]["status"], "TOOLCHAIN_VERSION_UNPARSEABLE")

    def test_mutation_treating_floating_channel_as_fixed_stops_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mutant = tmp_path / "gate.py"
            shutil.copy2(GATE, mutant)
            text = mutant.read_text(encoding="utf-8")
            needle = 'return None, None, "FLOATING_CHANNEL"'
            self.assertIn(needle, text)
            mutant.write_text(
                text.replace(needle, 'return (1, 8, 3), "1.8.3", "FIXED"'),
                encoding="utf-8",
            )

            repo = tmp_path / "repo"
            write(repo / ".github/workflows/test.yml", workflow_pin("stable"))
            write(repo / "src/T.sol", risky_source())
            proc = run_gate(repo, "--json", "--enforce", gate=mutant)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = load_json(proc)
            self.assertEqual(report["summary"]["error_count"], 0)
            self.assertEqual(report["summary"]["high_count"], 0)
            self.assertEqual(report["findings"][0]["severity"], "INFO")


if __name__ == "__main__":
    unittest.main()
