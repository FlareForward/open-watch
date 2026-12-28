from __future__ import annotations

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
ACTION_FILES = (ROOT / "action.yml", ROOT / ".github" / "workflows" / "test.yml")
ALLOWED_ACTIONS = {
    "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
}
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+?)(?:\s+#\s*(\S.*))?$")


class ActionLayoutTests(unittest.TestCase):
    def test_uses_lines_are_local_or_pinned_allowed_actions(self) -> None:
        found: list[str] = []
        for path in ACTION_FILES:
            self.assertTrue(path.is_file(), f"missing {path.relative_to(ROOT)}")
            for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if "uses:" not in line:
                    continue
                match = USES_RE.fullmatch(line)
                self.assertIsNotNone(
                    match,
                    f"could not read uses line {path.relative_to(ROOT)}:{line_number}",
                )
                assert match is not None
                reference, comment = match.groups()
                found.append(reference)
                with self.subTest(path=path.relative_to(ROOT), line=line_number):
                    if reference == "./":
                        self.assertIsNone(comment)
                        continue
                    name, separator, revision = reference.partition("@")
                    self.assertEqual(separator, "@")
                    self.assertIn(name, ALLOWED_ACTIONS)
                    self.assertRegex(revision, r"^[0-9a-f]{40}$")
                    self.assertEqual(revision, ALLOWED_ACTIONS[name])
                    self.assertIsNotNone(comment)
                    self.assertRegex(comment or "", r"^v[0-9]+\.[0-9]+\.[0-9]+$")
        self.assertTrue(found)


if __name__ == "__main__":
    unittest.main()
