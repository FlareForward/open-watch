#!/usr/bin/env python3
"""Detect Solidity MemoryByteArrayElementDeleteClearsWholeWord candidates.

This script is intentionally read-only and stdlib-only. It performs a
syntax-oriented scan and reports candidates for human review.
"""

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
from typing import Iterable


FIX_VERSION = (0, 8, 37)
IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
ENFORCE_EXIT_SEVERITIES = {"HIGH", "ERROR"}
ENFORCE_EXIT_CODES = {"MBD-001", "MBD-002"}

DELETE_ELEMENT_RE = re.compile(
    rf"\bdelete\s+(?P<base>{IDENT})\s*\[(?P<index>[^\];]*)\]\s*;",
    re.MULTILINE | re.DOTALL,
)
PRAGMA_RE = re.compile(r"\bpragma\s+solidity\s+(?P<expr>[^;]+);")
VERSION_RE = re.compile(
    r"(?P<op>>=|<=|\^|~|>|<|=)?\s*(?P<version>\d+\.\d+\.\d+)"
)
MEMORY_BYTES_RE = re.compile(rf"\bbytes\s+memory\s+(?P<name>{IDENT})\b")
NON_MEMORY_BYTES_RE = re.compile(
    rf"\bbytes\s+(?:storage|calldata)\s+(?P<name>{IDENT})\b"
)
FIXED_BYTES_RE = re.compile(
    rf"\bbytes(?:[1-9]|[12][0-9]|3[0-2])\s+"
    rf"(?:(?:public|private|internal|external|constant|immutable|override)\s+)*"
    rf"(?P<name>{IDENT})\b"
)
IMPLICIT_STORAGE_BYTES_RE = re.compile(
    rf"\bbytes\s+"
    rf"(?!(?:memory|storage|calldata)\b)"
    rf"(?:(?:public|private|internal|external|constant|immutable|override)\s+)*"
    rf"(?P<name>{IDENT})\b"
)
FUNCTION_HEAD_RE = re.compile(r"\b(?:function|constructor|fallback|receive)\b")
BYTE_LIKE_NAME_RE = re.compile(
    r"(?:^|_)(?:b|byte|bytes|buf|buffer|data|payload|blob|raw|encoded|"
    r"message|calldata|memory)(?:_|$)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class FunctionContext:
    start: int
    open_brace: int
    close_brace: int
    text: str

    def contains_body_offset(self, offset: int) -> bool:
        return self.open_brace < offset < self.close_brace


def make_status(code: str, name: str, severity: str, message: str, **fields: object) -> dict:
    status = {
        "code": code,
        "name": name,
        "severity": severity,
        "message": message,
    }
    status.update(fields)
    return status


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Detect memory bytes element delete candidates for MemoryByteArrayElementDeleteClearsWholeWord."
    )
    parser.add_argument("paths", nargs="+", help="Solidity files or directories to scan")
    parser.add_argument(
        "--human",
        action="store_true",
        help="Print a human-readable report instead of JSON",
    )
    parser.add_argument(
        "--enforce",
        action="store_true",
        help=(
            "Exit 1 when a HIGH/ERROR status or any MBD finding-class status is emitted; "
            "upstream severity labels are unchanged."
        ),
    )
    return parser.parse_args(argv)


def collect_solidity_files(paths: Iterable[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_file() and path.suffix == ".sol":
            files.append(path)
        elif path.is_dir():
            files.extend(p for p in path.rglob("*.sol") if p.is_file())
    return sorted({p.resolve() for p in files})


def sanitize_solidity(text: str) -> tuple[str, list[str]]:
    """Remove comments and strings while preserving offsets and newlines."""

    chars = list(text)
    errors: list[str] = []
    i = 0
    n = len(chars)

    while i < n:
        current = chars[i]
        nxt = chars[i + 1] if i + 1 < n else ""

        if current == "/" and nxt == "/":
            chars[i] = " "
            chars[i + 1] = " "
            i += 2
            while i < n and chars[i] != "\n":
                chars[i] = " "
                i += 1
            continue

        if current == "/" and nxt == "*":
            start = i
            chars[i] = " "
            chars[i + 1] = " "
            i += 2
            closed = False
            while i < n:
                if chars[i] == "*" and i + 1 < n and chars[i + 1] == "/":
                    chars[i] = " "
                    chars[i + 1] = " "
                    i += 2
                    closed = True
                    break
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
            if not closed:
                errors.append(f"unterminated block comment at offset {start}")
            continue

        if current in {"'", '"'}:
            quote = current
            start = i
            chars[i] = " "
            i += 1
            closed = False
            while i < n:
                if chars[i] == "\\":
                    chars[i] = " "
                    if i + 1 < n and chars[i + 1] != "\n":
                        chars[i + 1] = " "
                    i += 2
                    continue
                if chars[i] == quote:
                    chars[i] = " "
                    i += 1
                    closed = True
                    break
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
            if not closed:
                errors.append(f"unterminated string literal at offset {start}")
            continue

        i += 1

    return "".join(chars), errors


def brace_errors(clean: str) -> list[str]:
    errors: list[str] = []
    stack: list[int] = []
    for idx, char in enumerate(clean):
        if char == "{":
            stack.append(idx)
        elif char == "}":
            if not stack:
                errors.append(f"unmatched closing brace at offset {idx}")
            else:
                stack.pop()
    for idx in stack:
        errors.append(f"unmatched opening brace at offset {idx}")
    return errors


def matching_brace(clean: str, open_idx: int) -> int | None:
    depth = 0
    for idx in range(open_idx, len(clean)):
        if clean[idx] == "{":
            depth += 1
        elif clean[idx] == "}":
            depth -= 1
            if depth == 0:
                return idx
    return None


def find_function_contexts(clean: str) -> list[FunctionContext]:
    contexts: list[FunctionContext] = []
    for match in FUNCTION_HEAD_RE.finditer(clean):
        pos = match.end()
        open_brace = -1
        while pos < len(clean):
            if clean[pos] == ";":
                break
            if clean[pos] == "{":
                open_brace = pos
                break
            pos += 1
        if open_brace == -1:
            continue
        close_brace = matching_brace(clean, open_brace)
        if close_brace is None:
            continue
        contexts.append(
            FunctionContext(
                start=match.start(),
                open_brace=open_brace,
                close_brace=close_brace,
                text=clean[match.start() : close_brace + 1],
            )
        )
    return contexts


def context_for_offset(contexts: list[FunctionContext], clean: str, offset: int) -> str:
    for context in contexts:
        if context.contains_body_offset(offset):
            return context.text
    return clean


def collect_memory_bytes_names(context: str) -> set[str]:
    return {match.group("name") for match in MEMORY_BYTES_RE.finditer(context)}


def collect_non_memory_bytes_names(context: str) -> set[str]:
    names = {match.group("name") for match in NON_MEMORY_BYTES_RE.finditer(context)}
    names.update(match.group("name") for match in FIXED_BYTES_RE.finditer(context))
    names.update(match.group("name") for match in IMPLICIT_STORAGE_BYTES_RE.finditer(context))
    return names


def parse_version(raw: str) -> tuple[int, int, int]:
    major, minor, patch = raw.split(".")
    return int(major), int(minor), int(patch)


def strict_lower_bound_at_or_above_fix(version: tuple[int, int, int]) -> bool:
    if version >= FIX_VERSION:
        return True
    if version[:2] == FIX_VERSION[:2] and version[2] + 1 >= FIX_VERSION[2]:
        return True
    return False


def comparator_allows_only_fixed_versions(op: str, version: tuple[int, int, int]) -> bool:
    if op == ">":
        return strict_lower_bound_at_or_above_fix(version)
    return version >= FIX_VERSION


def pragma_floor_at_or_above_fix(clean: str) -> bool:
    pragmas = list(PRAGMA_RE.finditer(clean))
    if not pragmas:
        return False

    for pragma in pragmas:
        expression = pragma.group("expr")
        disjuncts = [part.strip() for part in expression.split("||")]
        if not disjuncts:
            return False

        for disjunct in disjuncts:
            lower_bounds: list[tuple[str, tuple[int, int, int]]] = []
            for version_match in VERSION_RE.finditer(disjunct):
                op = version_match.group("op") or "="
                if op in {"<", "<="}:
                    continue
                lower_bounds.append((op, parse_version(version_match.group("version"))))

            if not lower_bounds:
                return False

            if not any(
                comparator_allows_only_fixed_versions(op, version)
                for op, version in lower_bounds
            ):
                return False

    return True


def line_col(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_newline = text.rfind("\n", 0, offset)
    column = offset - last_newline
    return line, column


def byte_like_name(name: str) -> bool:
    return bool(BYTE_LIKE_NAME_RE.search(name))


def scan_file(path: Path) -> tuple[list[dict], int, int]:
    statuses: list[dict] = []
    finding_count = 0
    unresolved_count = 0

    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        statuses.append(
            make_status(
                "MBD-004",
                "UNPARSEABLE",
                "ERROR",
                "File is not valid UTF-8 and could not be scanned reliably.",
                file=str(path),
            )
        )
        return statuses, finding_count, unresolved_count
    except OSError as exc:
        statuses.append(
            make_status(
                "MBD-004",
                "UNPARSEABLE",
                "ERROR",
                f"File could not be read: {exc}",
                file=str(path),
            )
        )
        return statuses, finding_count, unresolved_count

    clean, sanitize_errors = sanitize_solidity(text)
    parse_errors = sanitize_errors + brace_errors(clean)
    if parse_errors:
        statuses.append(
            make_status(
                "MBD-004",
                "UNPARSEABLE",
                "ERROR",
                "; ".join(parse_errors),
                file=str(path),
            )
        )
        return statuses, finding_count, unresolved_count

    if pragma_floor_at_or_above_fix(clean):
        statuses.append(
            make_status(
                "MBD-003",
                "PRAGMA_ABOVE_FIX",
                "INFO",
                "Pragma floor is >= 0.8.37, so MemoryByteArrayElementDeleteClearsWholeWord cannot apply.",
                file=str(path),
            )
        )
        return statuses, finding_count, unresolved_count

    function_contexts = find_function_contexts(clean)
    file_non_memory_names = collect_non_memory_bytes_names(clean)
    for match in DELETE_ELEMENT_RE.finditer(clean):
        base = match.group("base")
        context = context_for_offset(function_contexts, clean, match.start())
        memory_names = collect_memory_bytes_names(context)
        non_memory_names = collect_non_memory_bytes_names(context) | file_non_memory_names
        line, column = line_col(text, match.start())

        if base in memory_names:
            finding_count += 1
            statuses.append(
                make_status(
                    "MBD-001",
                    "MEMORY_BYTES_ELEMENT_DELETE",
                    "LOW_MEDIUM",
                    "Candidate memory bytes element delete under legacy evmasm on solc <= 0.8.36.",
                    file=str(path),
                    line=line,
                    column=column,
                    base=base,
                )
            )
        elif base not in non_memory_names and byte_like_name(base):
            unresolved_count += 1
            statuses.append(
                make_status(
                    "MBD-002",
                    "BYTES_ELEMENT_DELETE_LOCATION_UNRESOLVED",
                    "MEDIUM",
                    "Byte-like element delete found, but the bytes data location could not be resolved syntactically.",
                    file=str(path),
                    line=line,
                    column=column,
                    base=base,
                )
            )

    return statuses, finding_count, unresolved_count


def overall_status(statuses: list[dict], finding_count: int, unresolved_count: int) -> str:
    severities = {status.get("severity") for status in statuses}
    if "ERROR" in severities:
        return "ERROR"
    if any(status.get("severity") == "HIGH" for status in statuses):
        return "HIGH"
    if finding_count:
        return "FINDINGS_PRESENT"
    if unresolved_count:
        return "REVIEW_REQUIRED"
    return "CLEAN"


def scan(paths: Iterable[str]) -> dict:
    files = collect_solidity_files(paths)
    statuses: list[dict] = []

    if not files:
        statuses.append(
            make_status(
                "NO_SOLIDITY_FILES_FOUND",
                "NO_SOLIDITY_FILES_FOUND",
                "ERROR",
                "No .sol files were found. Empty scans are not clean passes.",
            )
        )
        return {
            "schema": "openwatch.findings.v1",
            "tool": "memory-bytes-element-delete-overclear-audit",
            "files_scanned": 0,
            "finding_count": 0,
            "unresolved_count": 0,
            "status": "ERROR",
            "overall_status": "ERROR",
            "statuses": statuses,
        }

    statuses.append(
        make_status(
            "SOLIDITY_FILES_SCANNED",
            "SOLIDITY_FILES_SCANNED",
            "INFO",
            f"Scanned {len(files)} Solidity file(s).",
            file_count=len(files),
        )
    )

    finding_count = 0
    unresolved_count = 0
    for path in files:
        file_statuses, file_findings, file_unresolved = scan_file(path)
        statuses.extend(file_statuses)
        finding_count += file_findings
        unresolved_count += file_unresolved

    report_status = overall_status(statuses, finding_count, unresolved_count)
    return {
        "schema": "openwatch.findings.v1",
        "tool": "memory-bytes-element-delete-overclear-audit",
        "files_scanned": len(files),
        "finding_count": finding_count,
        "unresolved_count": unresolved_count,
        "status": report_status,
        "overall_status": report_status,
        "statuses": statuses,
    }


def print_human(report: dict) -> None:
    print(f"tool: {report['tool']}")
    print(f"overall_status: {report['overall_status']}")
    print(f"files_scanned: {report['files_scanned']}")
    print(f"finding_count: {report['finding_count']}")
    print(f"unresolved_count: {report['unresolved_count']}")
    print("statuses:")
    for status in report["statuses"]:
        location = ""
        if "file" in status:
            location = f" {status['file']}"
            if "line" in status and "column" in status:
                location += f":{status['line']}:{status['column']}"
        print(
            f"- {status['severity']} {status['code']} {status['name']}{location} - {status['message']}"
        )


def enforce_exit_required(statuses: list[dict]) -> bool:
    return any(
        status.get("severity") in ENFORCE_EXIT_SEVERITIES
        or status.get("code") in ENFORCE_EXIT_CODES
        for status in statuses
    )


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    report = scan(args.paths)
    for typed_path in args.paths:
        report = display_paths(report, os.path.abspath(os.path.expanduser(typed_path)), typed_path)

    if args.human:
        print_human(report)
    else:
        print(json.dumps(report, indent=2, sort_keys=True))

    if args.enforce and enforce_exit_required(report["statuses"]):
        return 1
    return 0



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
    raise SystemExit(main())
