from __future__ import annotations

import ast
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "tools" / "install_tools.py"
PUBLIC_FILES = (
    ROOT / "README.md",
    ROOT / "CREDITS.md",
    ROOT / "CONTRIBUTING.md",
    INSTALLER,
)
README_HEADINGS = (
    "# Open Watch",
    "## What you get",
    "## Pick your door",
    "## Run it yourself",
    "## Install the optional tools",
    "## Credits",
    "## Check a deployed contract",
    "## What the colors mean",
    "## What this check does and does not prove",
    "## Write a receipt",
    "## Source checks",
    "## How to read results",
    "## Public RPCs",
    "## Run it on every push with GitHub Actions",
    "## The rules we hold ourselves to",
    "## Contributing",
)


class FrontTests(unittest.TestCase):
    def test_installer_dry_run_prints_the_full_plan_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary)
            completed = subprocess.run(
                [sys.executable, str(INSTALLER), "--dry-run", "--root", str(target)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stderr, "")
            for expected in (
                "slither-analyzer==0.11.6",
                "solc-select==1.2.0",
                "0.8.24",
                "0.8.30",
                "0.8.34",
            ):
                with self.subTest(expected=expected):
                    self.assertIn(expected, completed.stdout)
            self.assertIn(f"VIRTUAL_ENV={(target / '.tools').resolve()}", completed.stdout)
            self.assertEqual(list(target.iterdir()), [])

    def test_installer_rejects_an_impossible_compiler_value_plainly(self) -> None:
        completed = subprocess.run(
            [
                sys.executable,
                str(INSTALLER),
                "--dry-run",
                "--compilers",
                "not-a-version",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(completed.returncode, 1)
        self.assertEqual(completed.stdout, "")
        message = completed.stderr.strip()
        self.assertTrue(message)
        self.assertNotIn("Traceback", message)
        self.assertNotIn("\n", message)
        self.assertRegex(message, r"^[A-Z].*[.!?]$")

    def test_installer_uses_only_the_standard_library(self) -> None:
        tree = ast.parse(INSTALLER.read_text(encoding="utf-8"), filename=str(INSTALLER))
        imported = {
            alias.name.split(".", 1)[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        imported.update(
            (node.module or "").split(".", 1)[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module != "__future__"
        )
        self.assertTrue(imported)
        self.assertTrue(all(name in sys.stdlib_module_names for name in imported), imported)

    def test_readme_has_every_front_page_section(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        headings = set(re.findall(r"^#{1,6} .+$", readme, re.MULTILINE))
        self.assertEqual(sorted(set(README_HEADINGS) - headings), [])

    def test_credits_has_a_license_for_every_entry(self) -> None:
        path = ROOT / "CREDITS.md"
        self.assertTrue(path.is_file())
        entries = [
            line for line in path.read_text(encoding="utf-8").splitlines() if line.startswith("- **")
        ]
        self.assertTrue(entries)
        for line in entries:
            with self.subTest(entry=line.split(":", 1)[0]):
                self.assertIn("License:", line)

    def test_contributing_guide_exists(self) -> None:
        self.assertTrue((ROOT / "CONTRIBUTING.md").is_file())

    def test_public_front_files_have_no_full_address(self) -> None:
        address = re.compile(r"0x[0-9a-fA-F]{40}\b")
        for path in PUBLIC_FILES:
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertIsNone(address.search(path.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
