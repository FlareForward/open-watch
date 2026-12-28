from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from checks import run_all


def check(name: str, verdict: str, status: str | None = None, reason: str | None = None) -> dict:
    return {
        "name": name,
        "status": status or verdict,
        "verdict": verdict,
        "findings": 1 if verdict == "review" else 0,
        "errors": [reason] if reason else [],
    }


class RunAllSummaryTests(unittest.TestCase):
    def test_counts_add_up_and_zero_sentences_are_plain(self) -> None:
        checks = [check("clean-one", "clean"), check("clean-two", "clean")]
        with mock.patch.object(run_all, "commit_phrase", return_value="on files with no recorded commit"):
            paragraph, counts = run_all.opening_summary(checks, Path("contracts"))

        self.assertEqual(counts, {"total": 2, "clean": 2, "review": 0, "error": 0})
        self.assertEqual(counts["total"], counts["clean"] + counts["review"] + counts["error"])
        self.assertIn("2 checks ran on files with no recorded commit", paragraph)
        self.assertIn("2 examined their subject and found nothing.", paragraph)
        self.assertIn("None found anything a person must read.", paragraph)
        self.assertNotIn("could not run", paragraph)
        self.assertIn("This is not a clearance.", paragraph)

    def test_error_and_singular_sentences(self) -> None:
        checks = [
            check("reader", "review"),
            check("vyper", "error", "NO_VYPER_FILES_FOUND"),
        ]
        revision = subprocess.CompletedProcess([], 0, "abc123def456\n", "")
        status = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(run_all, "_git_command", side_effect=[revision, status]):
            paragraph, counts = run_all.opening_summary(checks, Path("contracts"))

        self.assertEqual(counts, {"total": 2, "clean": 0, "review": 1, "error": 1})
        today = datetime.now(timezone.utc).date().isoformat()
        self.assertTrue(paragraph.startswith(
            f"2 checks were started on the project being scanned at commit abc123def456 on {today}."
        ))
        self.assertIn("1 found something a person must read.", paragraph)
        self.assertIn("1 could not run: vyper (no Vyper files in this folder).", paragraph)
        self.assertIn("No defect is confirmed by this run.", paragraph)
        self.assertIn("This is not a clearance.", paragraph)
        self.assertNotIn("examined their subject", paragraph)

    def test_folder_without_git_has_no_recorded_commit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            self.assertEqual(
                run_all.commit_phrase(Path(temporary)),
                "on files with no recorded commit",
            )

    def test_uncommitted_changes_are_reported(self) -> None:
        revision = subprocess.CompletedProcess([], 0, "abc123def456\n", "")
        status = subprocess.CompletedProcess([], 0, " M Contract.sol\n", "")
        with mock.patch.object(run_all, "_git_command", side_effect=[revision, status]):
            self.assertEqual(
                run_all.commit_phrase(Path("contracts")),
                "on the project being scanned at commit abc123def456 with uncommitted changes",
            )

    def test_sweep_carries_only_the_first_reason_and_cleans_its_paths(self) -> None:
        target = Path("contracts").resolve()
        document = {
            "status": "review",
            "findings": [
                {"why": f"Read {target}/One.sol and {Path.home()}/notes."},
                {"why": "Read the second match."},
            ],
        }
        completed = subprocess.CompletedProcess([], 0, json.dumps(document), "")
        stdout = io.StringIO()
        with (
            mock.patch.object(run_all, "check_directories", return_value=[run_all.HERE / "vyper-compiler-bug-pin-gate"]),
            mock.patch.object(run_all.subprocess, "run", return_value=completed),
            mock.patch.object(run_all, "commit_phrase", return_value="on files with no recorded commit"),
            contextlib.redirect_stdout(stdout),
        ):
            return_code = run_all.main(["contracts"])

        self.assertEqual(return_code, 0)
        sweep = json.loads(stdout.getvalue())
        row = sweep["checks"][0]
        self.assertEqual(row["status"], "review")
        self.assertEqual(row["verdict"], "review")
        self.assertEqual(row["findings"], 2)
        self.assertEqual(row["reason"], "Read contracts/One.sol and <home>/notes.")
        self.assertNotIn("second match", stdout.getvalue())
        self.assertNotIn("documents", sweep)

    def test_git_commands_disable_hooks_and_fsmonitor(self) -> None:
        completed = subprocess.CompletedProcess([], 0, "abc123def456\n", "")
        with mock.patch.object(run_all.subprocess, "run", return_value=completed) as runner:
            run_all._git_command(Path("contracts"), "rev-parse", "--short=12", "HEAD")
        command = runner.call_args.args[0]
        self.assertEqual(command[0], "git")
        self.assertIn("core.fsmonitor=false", command)
        self.assertIn("core.hooksPath=/dev/null", command)
        self.assertEqual(runner.call_args.kwargs["timeout"], 3)

    def test_summary_is_first_json_key(self) -> None:
        stdout = io.StringIO()
        with mock.patch.object(run_all, "check_directories", return_value=[]):
            with mock.patch.object(
                run_all, "commit_phrase", return_value="on files with no recorded commit"
            ):
                with contextlib.redirect_stdout(stdout):
                    return_code = run_all.main(["contracts"])

        output = stdout.getvalue()
        self.assertEqual(return_code, 0)
        self.assertTrue(output.startswith('{\n  "summary":'))
        document = json.loads(output)
        self.assertEqual(document["counts"], {"total": 0, "clean": 0, "review": 0, "error": 0})


if __name__ == "__main__":
    unittest.main()
