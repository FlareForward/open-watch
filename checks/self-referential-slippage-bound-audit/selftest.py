import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent
DETECT_PATH = ROOT / "check.py"
spec = importlib.util.spec_from_file_location("self_ref_detect", DETECT_PATH)
detect = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules[spec.name] = detect
spec.loader.exec_module(detect)


class DetectTests(unittest.TestCase):
    def scan(self, path):
        return detect.scan_path(path)

    def test_every_positive_fixture_fires(self):
        positives = sorted((ROOT / "fixtures" / "positive").glob("*.sol"))
        self.assertGreaterEqual(len(positives), 3)
        for fixture in positives:
            with self.subTest(fixture=fixture.name):
                result = self.scan(fixture)
                self.assertIn("HIGH_FINDINGS", result["statuses"])
                self.assertGreater(result["summary"]["finding_count"], 0)
                self.assertGreater(result["summary"]["high_count"], 0)

    def test_every_negative_fixture_does_not_fire(self):
        negatives = sorted((ROOT / "fixtures" / "negative").glob("*.sol"))
        self.assertGreaterEqual(len(negatives), 3)
        for fixture in negatives:
            with self.subTest(fixture=fixture.name):
                result = self.scan(fixture)
                self.assertEqual(0, result["summary"]["finding_count"])
                self.assertEqual(0, result["summary"]["high_count"])
                self.assertNotIn("HIGH_FINDINGS", result["statuses"])

    def test_empty_scan_statuses_are_named(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = Path(tmp)
            result = self.scan(empty_dir)
            self.assertEqual(["NO_FILES_FOUND"], result["statuses"])
            self.assertEqual(0, result["summary"]["finding_count"])

            (empty_dir / "OnlyInterface.sol").write_text(
                "pragma solidity ^0.8.20; interface OnlyInterface { function ping() external; }\n",
                encoding="utf-8",
            )
            result = self.scan(empty_dir)
            self.assertEqual(["NO_CANDIDATES_FOUND"], result["statuses"])
            self.assertEqual(0, result["summary"]["finding_count"])

    def test_cli_json_and_enforce_modes(self):
        positive_dir = ROOT / "fixtures" / "positive"
        proc = subprocess.run(
            [sys.executable, str(DETECT_PATH), str(positive_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema"], "openwatch.findings.v1")
        self.assertIn("HIGH_FINDINGS", payload["statuses"])
        self.assertGreater(payload["summary"]["finding_count"], 0)

        proc = subprocess.run(
            [sys.executable, str(DETECT_PATH), str(positive_dir), "--enforce"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(1, proc.returncode)


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(DetectTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        return 1
    completed = subprocess.run(
        [sys.executable, "-B", str(DETECT_PATH), str(ROOT / "fixtures"), "--human"],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0 or "statuses:" not in completed.stdout:
        print(f"FAIL: human fixture scan\n{completed.stdout}\n{completed.stderr}", file=sys.stderr)
        return 1
    print("PASS: human fixture scan")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
