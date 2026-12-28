#!/usr/bin/env python3
"""Exercise JSON, Markdown, output-file, and empty-scan behavior."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


CHECK_ROOT = Path(__file__).resolve().parent
CHECK = CHECK_ROOT / "check.py"
FIXTURES = CHECK_ROOT / "fixtures"


def run(*args: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECK), *map(str, args)],
        cwd=CHECK_ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def cell(label: str, ok: bool) -> bool:
    print(f"{'PASS' if ok else 'FAIL'} {label}")
    return ok


def main() -> int:
    privileged_run = run(FIXTURES / "privileged")
    privileged = json.loads(privileged_run.stdout)
    view_run = run(FIXTURES / "view-only")
    view_only = json.loads(view_run.stdout)
    markdown_run = run(FIXTURES / "privileged", "--markdown")

    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / "nested" / "worksheet.md"
        output_run = run(FIXTURES / "privileged", "--out", output)
        output_text = output.read_text(encoding="utf-8") if output.exists() else ""
        empty_run = run(Path(temporary) / "empty")
        empty = json.loads(empty_run.stdout)

    checks = [
        cell(
            "privilege map JSON",
            privileged_run.returncode == 0
            and privileged["status"] == "review"
            and privileged["role_constants"] == ["GUARDIAN_ROLE"]
            and {"ROLE:GUARDIAN_ROLE", "MOD:onlyKeeper", "SENDER:treasury", "PERMISSIONLESS"}
            <= set(privileged["gates"])
            and [row["function"] for row in privileged["permissionless"]] == ["deposit"],
        ),
        cell(
            "view-only scope passes",
            view_run.returncode == 0
            and view_only["status"] == "pass"
            and view_only["gates"] == [],
        ),
        cell(
            "Markdown guidance",
            markdown_run.returncode == 0
            and "maximum value" in markdown_run.stdout
            and "Cross-gate combination check" in markdown_run.stdout,
        ),
        cell(
            "exact output path",
            output_run.returncode == 0
            and output_run.stdout == ""
            and output_text.startswith("# Role Compromise Threat Model Worksheet"),
        ),
        cell(
            "empty scope is an error",
            empty_run.returncode == 2
            and empty["status"] == "error"
            and empty["errors"] == ["no Solidity files found"],
        ),
    ]
    return 0 if all(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
