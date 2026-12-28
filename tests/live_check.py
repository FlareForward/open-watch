#!/usr/bin/env python3
"""Run check #1 against the public targets listed in live_targets.json."""

import json
import os
import subprocess
import sys


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGETS = os.path.join(ROOT, "tests", "live_targets.json")


def main():
    try:
        with open(TARGETS, encoding="utf-8") as handle:
            targets = json.load(handle)
    except (OSError, json.JSONDecodeError):
        print("FAIL live_targets.json could not be read")
        return 1

    if not isinstance(targets, list):
        print("FAIL live_targets.json must contain a list")
        return 1

    failures = 0
    for target in targets:
        fields = ("chain", "address", "expect_color", "note")
        if (
            not isinstance(target, dict)
            or any(field not in target for field in fields)
            or any(not isinstance(target[field], str) for field in fields)
        ):
            print("FAIL target entry must contain text for every required field")
            failures += 1
            continue
        command = [
            sys.executable,
            "-m",
            "openwatch.check_keys",
            target["address"],
            "--chain",
            target["chain"],
            "--json",
        ]
        completed = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        try:
            if completed.returncode not in (0, 2):
                raise ValueError
            output = json.loads(completed.stdout)
            actual = output["answer"]["color"]
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            actual = "NO ANSWER"
        label = f"{target['chain']} {target['address']} {target['note']}"
        if actual == target["expect_color"]:
            print(f"PASS {label}")
        else:
            print(f"FAIL {label}: expected {target['expect_color']}, got {actual}")
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
