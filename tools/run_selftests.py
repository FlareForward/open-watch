#!/usr/bin/env python3
"""Run source-check selftests concurrently without interleaving their output."""

from __future__ import annotations

import concurrent.futures
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Result:
    path: Path
    returncode: int
    output: str


def run_selftest(path: Path) -> Result:
    descriptor, output_name = tempfile.mkstemp(prefix=f"{path.parent.name}-", suffix=".log")
    output_path = Path(output_name)
    environment = os.environ.copy()
    environment["OPENWATCH_INTERNAL_SELFTEST"] = "1"
    try:
        with os.fdopen(descriptor, "w+b") as output_file:
            try:
                completed = subprocess.run(
                    [sys.executable, "-B", str(path)],
                    cwd=ROOT,
                    stdout=output_file,
                    stderr=subprocess.STDOUT,
                    check=False,
                    env=environment,
                )
                returncode = completed.returncode
            except OSError as exc:
                output_file.write(f"FAIL {path}: could not start selftest: {exc}\n".encode())
                returncode = 1
            output_file.flush()
            output_file.seek(0)
            output = output_file.read().decode("utf-8", errors="replace")
        return Result(path, returncode, output)
    finally:
        output_path.unlink(missing_ok=True)


def job_count() -> int:
    raw_value = os.environ.get("OPENWATCH_JOBS", "4")
    try:
        jobs = int(raw_value)
    except ValueError as exc:
        raise ValueError("OPENWATCH_JOBS must be a positive integer") from exc
    if jobs < 1:
        raise ValueError("OPENWATCH_JOBS must be a positive integer")
    return jobs


def main() -> int:
    selftests = sorted((ROOT / "checks").glob("*/selftest.py"))
    try:
        jobs = job_count()
    except ValueError as exc:
        print(f"run_selftests: {exc}", file=sys.stderr)
        return 2
    failed = False
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
        futures = {executor.submit(run_selftest, path): path for path in selftests}
        for future in concurrent.futures.as_completed(futures):
            path = futures[future]
            try:
                result = future.result()
            except Exception as exc:
                print(f"FAIL {path}: selftest runner error: {exc}")
                failed = True
                continue
            sys.stdout.write(result.output)
            if result.output and not result.output.endswith("\n"):
                sys.stdout.write("\n")
            if result.returncode != 0 and not result.output:
                print(f"FAIL {result.path}: exited {result.returncode} without output")
            sys.stdout.flush()
            failed = failed or result.returncode != 0
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
