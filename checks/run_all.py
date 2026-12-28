#!/usr/bin/env python3
"""Run every Open Watch Solidity source check and print one JSON document."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

if __name__ == "__main__" and not __package__:
    from wording import findings_in
else:
    from checks.wording import findings_in


HERE = Path(__file__).resolve().parent
STATUS_VERDICTS = {
    "clean": "clean",
    "review": "review",
}

ERROR_REASON_TEXT = {
    "NO_VYPER_FILES_FOUND": "no Vyper files in this folder",
    "NO_SOLIDITY_FILES_FOUND": "no Solidity files in this folder",
    "NO_SOLIDITY_FILES_SCANNED": "no Solidity files were scanned",
    "NO_FOUNDRY_TEST_FILES_SCANNED": "no Foundry test files were scanned",
    "NO_FILES_FOUND": "no matching files in this folder",
    "NO_FILES_SCANNED": "no matching files were scanned",
    "NO_CANDIDATES_FOUND": "no candidate code was found",
    "SLITHER_UNAVAILABLE": "Slither is not available",
    "SOLC_UNAVAILABLE": "a Solidity compiler is not available",
    "PARSE_FAILED": "the Solidity source could not be parsed",
    "INVALID_TARGET": "the target is not a readable file or folder",
    "NO_PIN_FOUND": "no exact compiler version was found",
    "LIBRARY_VERSION_UNDETERMINED": "the library version could not be determined",
    "TOOLCHAIN_NOT_FOUND": "the build tools could not be found",
    "TOOLCHAIN_FLOATING_CHANNEL": "the project does not specify an exact tool version",
    "TOOLCHAIN_VERSION_UNPARSEABLE": "the tool version could not be read",
    "REPO_NOT_FOUND": "the repository could not be found",
    "UNPARSEABLE": "the source could not be parsed",
    "UNMEASURED": "the check could not analyze the source",
    "partial": "the check could only read part of the source",
    "error": "the check gave no further details",
}


def check_directories() -> list[Path]:
    return sorted(
        path
        for path in HERE.iterdir()
        if path.is_dir() and not path.name.startswith(".") and path.name != "__pycache__"
    )


def parse_json_output(output: str) -> list[dict[str, Any]]:
    text = output.strip()
    if not text:
        raise ValueError("check printed no JSON")
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        documents: list[dict[str, Any]] = []
        for line in text.splitlines():
            if not line.strip():
                continue
            document = json.loads(line)
            if not isinstance(document, dict):
                raise ValueError("check JSON must be an object")
            documents.append(document)
        return documents
    if not isinstance(document, dict):
        raise ValueError("check JSON must be an object")
    return [document]


def detailed_document(documents: list[dict[str, Any]]) -> dict[str, Any]:
    for document in documents:
        if any(key in document for key in ("errors", "findings", "statuses")):
            return document
    return documents[-1]


def last_error_line(stderr: str, fallback: str) -> str:
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    return lines[-1] if lines else fallback


def document_status(document: dict[str, Any]) -> str:
    value = document.get("status")
    if isinstance(value, str):
        return value
    summary = document.get("summary")
    if isinstance(summary, dict) and isinstance(summary.get("status"), str):
        return summary["status"]
    return "error"


def finding_count(document: dict[str, Any]) -> int:
    findings = document.get("findings")
    if isinstance(findings, list):
        return len(findings)
    count = document.get("finding_count")
    if isinstance(count, int):
        return count
    summary = document.get("summary")
    if isinstance(summary, dict) and isinstance(summary.get("findings"), int):
        return summary["findings"]
    return 0


def verdict_for(status: str) -> str:
    return STATUS_VERDICTS.get(status, "error")


def document_errors(document: dict[str, Any], status: str, verdict: str) -> list[str]:
    errors: list[str] = []
    direct_errors = document.get("errors")
    if isinstance(direct_errors, list):
        for error in direct_errors:
            if isinstance(error, dict):
                errors.append(
                    str(
                        error.get(
                            "message",
                            error.get("detail", error.get("reason", error.get("code", error))),
                        )
                    )
                )
            else:
                errors.append(str(error))

    statuses = document.get("statuses")
    if isinstance(statuses, list):
        errors.extend(
            str(item.get("message", item.get("detail", item.get("code", "error"))))
            for item in statuses
            if isinstance(item, dict) and item.get("kind") == "error"
        )

    files = document.get("files")
    if isinstance(files, list):
        for item in files:
            if not isinstance(item, dict):
                continue
            file_error = item.get("error")
            if isinstance(file_error, str):
                errors.append(file_error)
            elif isinstance(file_error, dict):
                detail = file_error.get("message", file_error.get("name"))
                if isinstance(detail, str) and detail:
                    errors.append(detail)
            file_errors = item.get("errors")
            if isinstance(file_errors, list):
                errors.extend(str(error) for error in file_errors)

    findings = document.get("findings")
    if isinstance(findings, list):
        errors.extend(
            str(item.get("message", item.get("detail", item.get("status", "error"))))
            for item in findings
            if isinstance(item, dict) and item.get("kind") == "error"
        )

    if verdict == "error" and not errors:
        errors.append(status)
    return errors


def error_document(message: str) -> dict[str, Any]:
    return {
        "schema": "openwatch.findings.v1",
        "status": "error",
        "findings": [],
        "errors": [message],
    }


def run_check(directory: Path, target: Path) -> tuple[dict[str, Any], bool, dict[str, Any]]:
    check_path = directory / "check.py"
    if not check_path.is_file():
        result = {
            "name": directory.name,
            "status": "error",
            "verdict": "error",
            "findings": 0,
            "errors": [f"missing check.py in {directory.name}"],
        }
        return result, True, error_document(result["errors"][0])

    command = [sys.executable, "-B", str(check_path), str(target)]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
    except OSError as exc:
        result = {
            "name": directory.name,
            "status": "error",
            "verdict": "error",
            "findings": 0,
            "errors": [f"could not start check.py: {exc}"],
        }
        return result, True, error_document(result["errors"][0])

    if completed.returncode != 0 and "Traceback (most recent call last)" in completed.stderr:
        result = {
            "name": directory.name,
            "status": "error",
            "verdict": "error",
            "findings": 0,
            "errors": [
                f"check.py could not run: {last_error_line(completed.stderr, 'Python error')}"
            ],
        }
        return result, True, error_document(result["errors"][0])

    try:
        document = detailed_document(parse_json_output(completed.stdout))
    except (ValueError, json.JSONDecodeError) as exc:
        detail = last_error_line(completed.stderr, str(exc))
        result = {
            "name": directory.name,
            "status": "error",
            "verdict": "error",
            "findings": 0,
            "errors": [f"check.py could not run: {detail}"],
        }
        return result, True, error_document(result["errors"][0])

    status = document_status(document)
    verdict = verdict_for(status)
    result = {
        "name": directory.name,
        "status": status,
        "verdict": verdict,
        "findings": finding_count(document),
        "errors": document_errors(document, status, verdict),
    }
    if verdict == "review":
        findings = findings_in(document)
        why = findings[0].get("why") if findings else None
        if isinstance(why, str) and why.strip():
            result["reason"] = why
    return result, False, document


def without_machine_paths(value: Any, absolute: str, typed: str) -> Any:
    """Return the value with the resolved target path written the way the user typed it.

    Result documents are shared and uploaded; a home folder has no place in them.
    """
    if isinstance(value, str):
        displayed = value.replace(absolute, typed) if absolute in value else value
        return displayed.replace(str(Path.home()), "<home>")
    if isinstance(value, list):
        return [without_machine_paths(item, absolute, typed) for item in value]
    if isinstance(value, dict):
        return {
            without_machine_paths(key, absolute, typed): without_machine_paths(item, absolute, typed)
            for key, item in value.items()
        }
    return value


def _git_command(target: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    directory = target if target.is_dir() else target.parent
    return subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-C",
            str(directory),
            *arguments,
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=3,
    )


def commit_phrase(target: Path) -> str:
    try:
        revision = _git_command(target, "rev-parse", "--short=12", "HEAD")
    except (OSError, subprocess.TimeoutExpired):
        return "on files with no recorded commit"
    sha = revision.stdout.strip().splitlines()[0] if revision.stdout.strip() else ""
    if revision.returncode != 0 or not sha:
        return "on files with no recorded commit"
    try:
        changes = _git_command(target, "status", "--porcelain", "--untracked-files=normal")
    except (OSError, subprocess.TimeoutExpired):
        changes = None
    dirty = changes is not None and changes.returncode == 0 and bool(changes.stdout.strip())
    suffix = " with uncommitted changes" if dirty else ""
    return f"on the project being scanned at commit {sha}{suffix}"


def _count_sentence(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count == 1 else plural}"


def short_error_reason(check: dict[str, Any]) -> str:
    status = str(check.get("status", "error"))
    errors = check.get("errors")
    text = str(errors[0]) if isinstance(errors, list) and errors else status
    if text in ERROR_REASON_TEXT:
        text = ERROR_REASON_TEXT[text]
    elif text.isupper() and (text == status or "_" in text):
        text = text.replace("_", " ").lower()
    first_line = next((line.strip() for line in text.splitlines() if line.strip()), "unknown reason")
    return first_line[:120]


def result_pattern(folder: Path) -> str:
    """Show the requested folder without publishing an absolute machine path."""
    if folder.is_absolute():
        folder = Path("...") / folder.name
    return str(folder / "<check>.json")


def opening_summary(checks: list[dict[str, Any]], target: Path) -> tuple[str, dict[str, int]]:
    counts = {
        "total": len(checks),
        "clean": sum(item.get("verdict") == "clean" for item in checks),
        "review": sum(item.get("verdict") == "review" for item in checks),
        "error": sum(item.get("verdict") == "error" for item in checks),
    }
    check_word = "check" if counts["total"] == 1 else "checks"
    verb = "ran"
    if counts["error"]:
        verb = "was started" if counts["total"] == 1 else "were started"
    today = datetime.now(timezone.utc).date().isoformat()
    sentences = [f"{counts['total']} {check_word} {verb} {commit_phrase(target)} on {today}."]
    if counts["clean"]:
        subject = _count_sentence(counts["clean"], "examined its subject", "examined their subject")
        sentences.append(f"{subject} and found nothing.")
    if counts["review"]:
        subject = _count_sentence(
            counts["review"], "found something a person must read", "found something a person must read"
        )
        sentences.append(f"{subject}.")
    else:
        sentences.append("None found anything a person must read.")
    if counts["error"]:
        reasons = "; ".join(
            f"{item['name']} ({short_error_reason(item)})"
            for item in checks
            if item.get("verdict") == "error"
        )
        subject = _count_sentence(counts["error"], "could not run", "could not run")
        sentences.append(f"{subject}: {reasons}.")
    sentences.append(
        "No defect is confirmed by this run. A check reports code that matches a pattern. "
        "A person decides whether it matters."
    )
    sentences.append("This is not a clearance. It shows which basic checks ran.")
    return " ".join(sentences), counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print one readable result line per check to standard error.",
    )
    parser.add_argument(
        "--out",
        metavar="DIR",
        help="Write each check's complete JSON document to this folder.",
    )
    parser.add_argument("target", help="Solidity folder to scan")
    args = parser.parse_args(argv)

    supplied_target = args.target
    target = Path(supplied_target).resolve()
    checks: list[dict[str, Any]] = []
    failed_to_run = False
    output_directory = Path(args.out) if args.out else None
    if output_directory is not None:
        try:
            output_directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            parser.error(f"could not create output folder: {exc}")
    for directory in check_directories():
        result, failed, document = run_check(directory, target)
        displayed_target = supplied_target.rstrip("/") or "."
        checks.append(without_machine_paths(result, str(target), displayed_target))
        if output_directory is not None:
            scrubbed = without_machine_paths(document, str(target), displayed_target)
            try:
                (output_directory / f"{directory.name}.json").write_text(
                    json.dumps(scrubbed, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            except OSError as exc:
                checks[-1]["status"] = "error"
                checks[-1]["verdict"] = "error"
                checks[-1]["errors"].append(f"could not write result document: {exc}")
                failed = True
        failed_to_run = failed_to_run or failed

    paragraph, counts = opening_summary(checks, target)
    sweep = {
        "summary": paragraph,
        "counts": counts,
        "schema": "openwatch.sweep.v1",
        "target": supplied_target,
        "checks": checks,
    }
    if args.out:
        sweep["documents"] = args.out
    print(
        json.dumps(
            sweep,
            indent=2,
        )
    )
    if args.summary:
        print(paragraph, file=sys.stderr)
        verdict_width = max(len(str(item["verdict"])) for item in checks)
        for item in checks:
            print(
                f"{item['verdict']:<{verdict_width}}  {item['status']}  {item['name']}",
                file=sys.stderr,
            )
        if output_directory is not None:
            print(
                f"Look for each check's complete result in {result_pattern(output_directory)}.",
                file=sys.stderr,
            )
    return 2 if failed_to_run else 0


if __name__ == "__main__":
    raise SystemExit(main())
