from __future__ import annotations

import json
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


if __name__ == "__main__":
    unittest.main()
