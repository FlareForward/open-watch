#!/usr/bin/env python3
"""Detect cross-layer canonicalization mismatch patterns in Solidity source."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
_MESSAGE_FIELDS = frozenset({"detail", "error", "errors", "message", "stderr", "stdout"})


def display_paths(value, resolved_root, typed_root, field=""):
    """Rewrite resolved paths in a report without changing its structure."""
    root = os.path.abspath(os.fspath(resolved_root))
    prefix = root + os.sep
    if isinstance(value, dict):
        return {
            display_paths(key, root, typed_root, "__key__"): display_paths(
                item, root, typed_root, str(key)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [display_paths(item, root, typed_root, field) for item in value]
    if not isinstance(value, str):
        return value
    if value == root:
        return typed_root
    if field in _MESSAGE_FIELDS and root in value:
        return value.replace(root, typed_root)
    if prefix not in value:
        return value
    if field in _MESSAGE_FIELDS:
        displayed_prefix = typed_root.rstrip("/\\") + os.sep
        return value.replace(prefix, displayed_prefix)
    return value.replace(prefix, "").replace(os.sep, "/")
from dataclasses import dataclass
from pathlib import Path
from typing import Any


DETECTOR = "cross-layer-canonicalization-mismatch-audit"
VULN_CLASS = "cross-layer-canonicalization-mismatch"
SCHEMA = "openwatch.findings.v1"
DEFAULT_SOLC_VERSION = "0.8.24"
EXCLUDED_DIRS = {".git", "node_modules", "out", "cache", "artifacts", "broadcast", "lib"}

COMMENT_OR_STRING_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'"
)
FUNCTION_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(")
RAW_BYTES_PARAM_RE = re.compile(r"\bbytes\s+calldata\s+[A-Za-z_][A-Za-z0-9_]*\b")
DECODE_RE = re.compile(
    r"(?P<type>[A-Za-z_][A-Za-z0-9_]*)\s*\[\s*\]\s+memory\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*abi\.decode\s*\("
)
VALUE_EFFECT_RE = re.compile(
    r"\.\s*(?:transfer|send|safeTransfer|safeTransferFrom|transferFrom)\s*\("
    r"|\.\s*call\s*\{[^{}]*\bvalue\s*:"
)


@dataclass(frozen=True)
class FunctionBlock:
    name: str
    header: str
    body: str
    body_offset: int


def scrub(text: str) -> str:
    """Remove comments and strings while preserving offsets and newlines."""

    def blank(match: re.Match[str]) -> str:
        return "".join("\n" if char == "\n" else " " for char in match.group(0))

    return COMMENT_OR_STRING_RE.sub(blank, text)


def matching_brace(text: str, opening: int) -> int:
    depth = 0
    for index in range(opening, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return -1


def functions(code: str) -> list[FunctionBlock]:
    blocks: list[FunctionBlock] = []
    for match in FUNCTION_RE.finditer(code):
        opening = code.find("{", match.end())
        semicolon = code.find(";", match.end())
        if opening < 0 or (semicolon >= 0 and semicolon < opening):
            continue
        closing = matching_brace(code, opening)
        if closing < 0:
            continue
        blocks.append(
            FunctionBlock(
                name=match.group("name"),
                header=code[match.start() : opening],
                body=code[opening + 1 : closing],
                body_offset=opening + 1,
            )
        )
    return blocks


def line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def statement_at(text: str, offset: int) -> str:
    start = max(text.rfind(";", 0, offset), text.rfind("{", 0, offset), text.rfind("\n", 0, offset))
    end_candidates = [position for position in (text.find(";", offset), text.find("\n", offset)) if position >= 0]
    end = min(end_candidates) if end_candidates else min(len(text), offset + 240)
    return " ".join(text[start + 1 : end + 1].split())


def singleton_rejected(body: str, collection: str) -> bool:
    escaped = re.escape(collection)
    return bool(
        re.search(
            rf"\b(?:require|assert)\s*\([^;]*\b{escaped}\s*\.\s*length\s*==\s*1\b",
            body,
            re.S,
        )
        or re.search(
            rf"\bif\s*\([^)]*\b{escaped}\s*\.\s*length\s*!=\s*1\b[^)]*\)\s*"
            rf"(?:\{{[^{{}}]*\b(?:revert|assert)\b|\b(?:revert|assert)\b)",
            body,
            re.S,
        )
    )


def finding(path: Path, raw: str, block: FunctionBlock, collection: str, offset: int) -> dict[str, Any]:
    absolute_offset = block.body_offset + offset
    return {
        "id": "CLCM-001",
        "rule": "CLCM-001-RAW-DECODED-AGGREGATE-SILENTLY-SELECTED",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "severity": "HIGH",
        "title": "Raw decoded aggregate is selected without canonical cardinality rejection",
        "file": str(path),
        "line": line_number(raw, absolute_offset),
        "function": block.name,
        "evidence": statement_at(raw, absolute_offset),
        "reason": (
            "A public or external function decodes a raw bytes payload into an array, selects an entry, "
            "and reaches a value-moving effect without requiring exactly one canonical entry."
        ),
        "signals": [
            "raw_bytes_abi_decode",
            "decoded_aggregate_selection",
            "missing_singleton_rejection",
            "value_moving_effect",
        ],
        "collection": collection,
    }


def scan_file(path: Path) -> tuple[list[dict[str, Any]], dict[str, int]]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    code = scrub(raw)
    output: list[dict[str, Any]] = []
    counters = {"functions_scanned": 0, "raw_decode_functions": 0, "rejecting_functions_suppressed": 0}

    for block in functions(code):
        if not re.search(r"\b(?:public|external)\b", block.header):
            continue
        counters["functions_scanned"] += 1
        if not RAW_BYTES_PARAM_RE.search(block.header):
            continue
        decodes = list(DECODE_RE.finditer(block.body))
        if not decodes:
            continue
        counters["raw_decode_functions"] += 1
        if not VALUE_EFFECT_RE.search(block.body):
            continue
        for decode in decodes:
            collection = decode.group("name")
            selection = re.search(rf"\b{re.escape(collection)}\s*\[[^\]]+\]", block.body[decode.end() :])
            if selection is None:
                continue
            if singleton_rejected(block.body, collection):
                counters["rejecting_functions_suppressed"] += 1
                continue
            selection_offset = decode.end() + selection.start()
            output.append(finding(path, raw, block, collection, selection_offset))
            break
    return output, counters


def solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    files: list[Path] = []
    for root, directories, names in os.walk(target):
        directories[:] = sorted(name for name in directories if name not in EXCLUDED_DIRS)
        for name in sorted(names):
            if name.endswith(".sol"):
                files.append(Path(root) / name)
    return files


def analyze(target: Path, solc_version: str) -> dict[str, Any]:
    files = solidity_files(target)
    all_findings: list[dict[str, Any]] = []
    errors: list[str] = []
    counters = {"functions_scanned": 0, "raw_decode_functions": 0, "rejecting_functions_suppressed": 0}
    for path in files:
        try:
            file_findings, file_counters = scan_file(path)
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        all_findings.extend(file_findings)
        for key, value in file_counters.items():
            counters[key] += value
    if not files and not errors:
        errors.append("no Solidity files found")

    all_findings.sort(key=lambda item: (item["file"], item["line"], item["rule"]))
    return {
        "schema": SCHEMA,
        "detector": DETECTOR,
        "target": str(target),
        "status": "error" if errors else ("review-needed" if all_findings else "pass"),
        "summary": {
            "files_scanned": len(files),
            "findings": len(all_findings),
            "HIGH": len(all_findings),
            **counters,
        },
        "findings": all_findings,
        "errors": errors,
        "metadata": {
            "scanner": "stdlib-source-structure",
            "compiler_version_hint": solc_version,
            "dedup_key": ["rule", "file", "line"],
        },
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity file or directory to scan")
    parser.add_argument("--solc-version", default=os.environ.get("SOLC_VERSION", DEFAULT_SOLC_VERSION))
    parser.add_argument("--include-none", action="store_true", help="accepted for command compatibility")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    target = Path(args.target).resolve()
    if not target.exists():
        result = {
            "schema": SCHEMA,
            "detector": DETECTOR,
            "target": str(target),
            "status": "error",
            "summary": {"files_scanned": 0, "findings": 0},
            "findings": [],
            "errors": [f"target does not exist: {target}"],
        }
    else:
        result = analyze(target, args.solc_version)
    result = display_paths(result, target, args.target)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 2 if result["status"] == "error" else 0



def _openwatch_public_wording() -> int | None:
    import os as _wording_os
    import sys as _wording_sys
    from pathlib import Path as _WordingPath

    if _wording_os.environ.get("OPENWATCH_WORDING_INTERNAL") or _wording_os.environ.get(
        "OPENWATCH_INTERNAL_SELFTEST"
    ):
        return None
    _checks_dir = _WordingPath(__file__).resolve().parents[1]
    if not (_checks_dir / "wording.py").is_file():
        return None
    if str(_checks_dir) not in _wording_sys.path:
        _wording_sys.path.insert(0, str(_checks_dir))
    from wording import run_check_cli

    return run_check_cli(__file__, _wording_sys.argv[1:])


if __name__ == "__main__":
    _wording_status = _openwatch_public_wording()
    if _wording_status is not None:
        raise SystemExit(_wording_status)

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
