from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "checks" / "run_all.py"


class RunAllPathTests(unittest.TestCase):
    def test_sweep_document_never_contains_the_machine_path(self) -> None:
        """A shared sweep document must name files the way the user typed the target."""
        typed = "checks/partial-decode-liability-omission-audit/fixtures"
        completed = subprocess.run(
            [sys.executable, "-B", str(RUNNER), typed],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertIn(completed.returncode, (0, 2))
        self.assertNotIn(str(ROOT), completed.stdout)
        self.assertNotIn(str(Path.home()), completed.stdout)
        self.assertIn(typed, completed.stdout)

    def test_individual_checks_never_contain_machine_paths(self) -> None:
        """A directly invoked check must not expose paths from this machine."""
        for check_path in sorted((ROOT / "checks").glob("*/check.py")):
            check_dir = check_path.parent
            target = check_dir / "fixtures"
            if not target.is_dir():
                target = check_dir
            typed = target.relative_to(ROOT).as_posix()
            with self.subTest(check=check_dir.name):
                completed = subprocess.run(
                    [sys.executable, "-B", str(check_path), typed],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                output = completed.stdout + completed.stderr
                self.assertNotIn(str(ROOT), output)
                self.assertNotIn(str(Path.home()), output)

    def test_sweep_writes_scrubbed_complete_documents(self) -> None:
        typed = "checks/uniswap-v4-hook-audit/fixtures"
        with tempfile.TemporaryDirectory() as temporary:
            output_dir = Path(temporary) / "openwatch-checks"
            completed = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(RUNNER),
                    "--out",
                    str(output_dir),
                    typed,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertIn(completed.returncode, (0, 2), completed.stderr)
            sweep = json.loads(completed.stdout)
            self.assertEqual(sweep["documents"], str(output_dir))
            documents = sorted(output_dir.glob("*.json"))
            self.assertEqual(len(documents), len(sweep["checks"]))
            for path in documents:
                text = path.read_text(encoding="utf-8")
                self.assertNotIn(str(ROOT), text)
                self.assertNotIn(str(Path.home()), text)
                self.assertTrue(json.loads(text)["schema"].startswith("openwatch."))

    def test_solc_check_denied_parent_and_denied_required_file_hide_machine_paths(self) -> None:
        """Denied optional ancestors stay clean; denied required files stay explicit errors without machine paths."""
        check_path = ROOT / "checks" / "solc-compiler-bug-pin-gate" / "check.py"
        with tempfile.TemporaryDirectory() as temporary:
            temp_root = Path(temporary).resolve()
            denied_parent = temp_root / "denied-parent"
            standalone_src = denied_parent / "standalone" / "src"
            standalone_src.mkdir(parents=True)
            sol_file = standalone_src / "Probe.sol"
            sol_file.write_text(
                "// SPDX-License-Identifier: MIT\npragma solidity 0.8.35;\ncontract Probe {}\n",
                encoding="utf-8",
            )
            denied_parent.chmod(0o111)
            try:
                completed = subprocess.run(
                    [sys.executable, "-B", str(check_path), str(sol_file)],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                output = completed.stdout + completed.stderr
                self.assertEqual(completed.returncode, 0, output)
                document = json.loads(completed.stdout)
                self.assertEqual(document["status"], "review")
                self.assertEqual(document["errors"], [])
                self.assertNotIn(str(ROOT), output)
                self.assertNotIn(str(Path.home()), output)
                self.assertNotIn(str(temp_root), output)
                self.assertNotIn("denied-parent", output)
            finally:
                denied_parent.chmod(0o755)

            required_dir = temp_root / "required-project"
            required_src = required_dir / "src"
            required_src.mkdir(parents=True)
            (required_dir / "foundry.toml").write_text(
                '[profile.default]\nsolc_version = "0.8.39"\n',
                encoding="utf-8",
            )
            required_sol = required_src / "Secret.sol"
            required_sol.write_text(
                "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Secret {}\n",
                encoding="utf-8",
            )
            if os.geteuid() != 0:
                required_sol.chmod(0o000)
                try:
                    completed = subprocess.run(
                        [sys.executable, "-B", str(check_path), "--enforce", str(required_sol)],
                        cwd=ROOT,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    output = completed.stdout + completed.stderr
                    self.assertEqual(completed.returncode, 1, output)
                    document = json.loads(completed.stdout)
                    self.assertEqual(document["status"], "error")
                    self.assertEqual(document["errors"][0]["code"], "INPUT_UNREADABLE")
                    self.assertNotIn(str(ROOT), output)
                    self.assertNotIn(str(Path.home()), output)
                    self.assertNotIn(str(temp_root), output)
                finally:
                    required_sol.chmod(0o644)


if __name__ == "__main__":
    unittest.main()
