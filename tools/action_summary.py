#!/usr/bin/env python3
"""Write the GitHub Actions summary and outputs for an Open Watch run."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any, Iterable

if __name__ == "__main__" and not __package__:
    # The Action runs this script from the project being scanned.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from checks.run_all import result_pattern, short_error_reason


VERDICTS = ("clean", "review", "error")
COLORS = ("GREEN", "YELLOW", "RED", "GRAY")
CHAIN_RE = re.compile(r"^[a-z0-9-]{1,32}$")
ADDRESS_RE = re.compile(r"^0x[0-9a-f]{40}$")


@dataclass(frozen=True)
class KeyAnswer:
    chain: str
    address: str
    color: str
    sentence: str


@dataclass(frozen=True)
class SummaryResult:
    text: str
    source_verdicts: str
    key_answers: str
    enforce_failed: bool


def _read_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        document = json.load(handle)
    if not isinstance(document, dict):
        raise ValueError(f"{path} must contain one JSON object")
    return document


def _source_checks(document: dict[str, Any]) -> list[dict[str, Any]]:
    raw_checks = document.get("checks")
    if not isinstance(raw_checks, list):
        raise ValueError("the source result must contain a checks list")

    checks: list[dict[str, Any]] = []
    for index, raw_check in enumerate(raw_checks, 1):
        if not isinstance(raw_check, dict):
            raise ValueError(f"source check {index} must be an object")
        name = raw_check.get("name")
        status = raw_check.get("status")
        verdict = raw_check.get("verdict")
        findings = raw_check.get("findings")
        if not all(
            isinstance(value, str) and value for value in (name, status, verdict)
        ):
            raise ValueError(f"source check {index} has an invalid name, status, or verdict")
        assert isinstance(name, str)
        assert isinstance(status, str)
        assert isinstance(verdict, str)
        if verdict not in VERDICTS:
            raise ValueError(f"source check {index} has an unknown verdict")
        if not isinstance(findings, int) or isinstance(findings, bool) or findings < 0:
            raise ValueError(f"source check {index} has invalid findings")
        raw_errors = raw_check.get("errors", [])
        reason = raw_check.get("reason")
        if not isinstance(raw_errors, list) or not all(
            isinstance(error, str) and error for error in raw_errors
        ):
            raise ValueError(f"source check {index} has invalid errors")
        checks.append(
            {
                "name": name,
                "status": status,
                "verdict": verdict,
                "findings": findings,
                "errors": raw_errors,
                "reason": reason if isinstance(reason, str) else "",
            }
        )
    return checks


def _source_paragraph(document: dict[str, Any]) -> str:
    paragraph = document.get("summary")
    if not isinstance(paragraph, str) or not paragraph.strip():
        raise ValueError("the source result must contain a summary paragraph")
    return paragraph


def _key_answer(document: dict[str, Any], path: Path) -> KeyAnswer:
    subject = document.get("subject")
    answer = document.get("answer")
    if not isinstance(subject, dict) or not isinstance(answer, dict):
        raise ValueError(f"{path} must contain subject and answer objects")

    chain = subject.get("chain")
    address = subject.get("address")
    color = answer.get("color")
    sentence = answer.get("sentence")
    if not isinstance(chain, str) or CHAIN_RE.fullmatch(chain) is None:
        raise ValueError(f"{path} has an invalid chain name")
    if not isinstance(address, str) or ADDRESS_RE.fullmatch(address) is None:
        raise ValueError(f"{path} has an invalid contract address")
    if color not in COLORS:
        raise ValueError(f"{path} has an unknown answer color")
    if not isinstance(sentence, str) or not sentence or "\n" in sentence or "\r" in sentence:
        raise ValueError(f"{path} has an invalid answer sentence")
    return KeyAnswer(chain=chain, address=address, color=color, sentence=sentence)


def _markdown_cell(value: str) -> str:
    return " ".join(value.splitlines()).replace("\\", "\\\\").replace("|", "\\|")


def _markdown_text(value: str) -> str:
    escaped = value.replace("\\", "\\\\")
    for character in ("*", "_", "[", "]", "<", ">", "#", "|"):
        escaped = escaped.replace(character, "\\" + character)
    return escaped.replace("\n", " ")


def build_summary(
    source_document: dict[str, Any],
    receipt_documents: Iterable[tuple[Path, dict[str, Any]]],
    *,
    slither_available: bool = True,
    fail_on_error: bool = False,
) -> SummaryResult:
    checks = _source_checks(source_document)
    paragraph = _source_paragraph(source_document)
    key_answers = [_key_answer(document, path) for path, document in receipt_documents]

    counts = {verdict: 0 for verdict in VERDICTS}
    for check in checks:
        counts[check["verdict"]] += 1

    priority = {"review": 0, "error": 1, "clean": 2}
    ordered_checks = sorted(
        enumerate(checks), key=lambda item: (priority[item[1]["verdict"]], item[0])
    )

    lines = ["# Open Watch results", "", _markdown_text(paragraph), ""]
    if key_answers:
        for answer in key_answers:
            subject = f"{answer.chain}:{answer.address}"
            lines.append(f"- **{answer.color}** for `{subject}`: {answer.sentence}")
    else:
        lines.append("This run did not check who can change the contracts.")

    lines.extend(
        [
            "",
            "Each number counts places in the code to read. A hyphen means the check could not run. "
            "For review rows, the reason explains the first match.",
            "",
            "| Verdict | Check | Places to read | Reason |",
            "|---|---|---:|---|",
        ]
    )
    for _, check in ordered_checks:
        verdict = check["verdict"]
        places = "-" if verdict == "error" else str(check["findings"])
        reason = ""
        if verdict == "error":
            reason = short_error_reason(check)
        elif verdict == "review":
            reason = check["reason"].strip() or "No reason was provided."
        lines.append(
            f"| {verdict} | {_markdown_cell(check['name'])} | {places} | {_markdown_cell(reason)} |"
        )

    lines.extend(["", "An error verdict is never an all-clear."])
    documents = source_document.get("documents")
    if isinstance(documents, str) and documents:
        folder = Path(documents)
        location = _markdown_cell(result_pattern(folder)).replace("`", "\\`")
        lines.extend(["", f"Look for each check's complete result in `{location}`."])
        if folder == Path("openwatch-checks"):
            lines.append("In GitHub Actions, download the `openwatch-results` artifact to find these files.")
    unavailable_count = sum(
        check["status"] == "SLITHER_UNAVAILABLE" for check in checks
    )
    if unavailable_count:
        check_word = "check" if unavailable_count == 1 else "checks"
        lines.extend(
            [
                "",
                f"Slither was unavailable, so {unavailable_count} {check_word} could not run. "
                "Set `install-slither` to `true` or install Slither yourself.",
            ]
        )
    elif not slither_available:
        lines.extend(["", "The optional Slither install did not run, but no check reported it missing."])

    source_failed = any(
        check["verdict"] == "review"
        or (fail_on_error and check["verdict"] == "error")
        for check in checks
    )
    key_failed = any(answer.color in ("RED", "GRAY") for answer in key_answers)
    return SummaryResult(
        text="\n".join(lines) + "\n",
        source_verdicts=" ".join(
            f"{verdict}={counts[verdict]}" for verdict in VERDICTS
        ),
        key_answers=",".join(
            f"{answer.chain}:{answer.address}:{answer.color}" for answer in key_answers
        ),
        enforce_failed=source_failed or key_failed,
    )


def _write_outputs(path: Path, result: SummaryResult) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(f"source_verdicts={result.source_verdicts}\n")
        handle.write(f"key_answers={result.key_answers}\n")
        handle.write("results_path=openwatch-source-checks.json\n")
        handle.write(
            f"enforce_failed={'true' if result.enforce_failed else 'false'}\n"
        )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--summary",
        required=True,
        metavar="PATH",
        help="write the Markdown job summary to this path",
    )
    parser.add_argument(
        "--output",
        metavar="PATH",
        help="append action outputs to this path",
    )
    parser.add_argument(
        "--fail-on-error",
        action="store_true",
        help="make error source verdicts fail enforcement",
    )
    parser.add_argument(
        "--slither-available",
        choices=("true", "false"),
        default="true",
        help="say whether the optional Slither installation worked",
    )
    parser.add_argument(
        "json_files",
        nargs="+",
        metavar="JSON",
        help="the source result followed by zero or more key-check receipts",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    paths = [Path(value) for value in args.json_files]
    try:
        source_document = _read_json(paths[0])
        receipt_documents = [(path, _read_json(path)) for path in paths[1:]]
        result = build_summary(
            source_document,
            receipt_documents,
            slither_available=args.slither_available == "true",
            fail_on_error=args.fail_on_error,
        )
        Path(args.summary).write_text(result.text, encoding="utf-8")
        if args.output:
            _write_outputs(Path(args.output), result)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
