#!/usr/bin/env python3
"""Read-only detector for Foundry expectRevert vacuous-match risk."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional


FIXED_VERSION = (1, 8, 3)
EXCLUDED_DIRS = {"lib", "node_modules", "out", "cache"}
ERROR_STATUSES = {
    "REPO_NOT_FOUND",
    "TOOLCHAIN_NOT_FOUND",
    "TOOLCHAIN_FLOATING_CHANNEL",
    "TOOLCHAIN_VERSION_UNPARSEABLE",
    "NO_FOUNDRY_TEST_FILES_SCANNED",
}
HIGH_STATUSES = {"TOOLCHAIN_UNPUBLISHED_1_8_2"}


@dataclass
class ToolchainSource:
    source: str
    raw: str
    version: Optional[str]
    status: str
    file: Optional[str] = None
    line: Optional[int] = None
    active: bool = False

    def to_json(self) -> dict:
        data = {
            "source": self.source,
            "raw": self.raw,
            "version": self.version,
            "status": self.status,
            "active": self.active,
        }
        if self.file is not None:
            data["file"] = self.file
        if self.line is not None:
            data["line"] = self.line
        return data


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Detect Foundry expectRevert patterns affected by pre-1.8.3 revert-data matching."
    )
    parser.add_argument("repo_path", help="Repository path to scan")
    parser.add_argument("--json", action="store_true", help="Accepted as a no-op for compatibility")
    parser.add_argument("--human", action="store_true", help="Emit the text report")
    parser.add_argument("--enforce", action="store_true", help="Exit 1 on any HIGH or ERROR")
    parser.add_argument("--forge-version", help="Explicit Forge version, e.g. 1.8.3")
    return parser.parse_args(argv)


def relpath(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def parse_version(raw: str) -> tuple[Optional[tuple[int, int, int]], Optional[str], str]:
    value = raw.strip().strip("'\"")
    lowered = value.lower()
    if "nightly" in lowered:
        return None, None, "NIGHTLY"
    if lowered in {"stable", "latest"}:
        return None, None, "FLOATING_CHANNEL"
    match = re.search(r"v?(\d+)\.(\d+)\.(\d+)", value)
    if not match:
        return None, None, "UNPARSEABLE"
    version = tuple(int(part) for part in match.groups())
    normalized = ".".join(str(part) for part in version)
    if version == (1, 8, 2):
        return version, normalized, "UNPUBLISHED_1_8_2"
    if version < FIXED_VERSION:
        return version, normalized, "AFFECTED"
    return version, normalized, "FIXED"


def make_toolchain_source(
    source: str,
    raw: str,
    *,
    file: Optional[str] = None,
    line: Optional[int] = None,
    active: bool = False,
) -> ToolchainSource:
    _version_tuple, normalized, status = parse_version(raw)
    return ToolchainSource(
        source=source,
        raw=raw.strip(),
        version=normalized,
        status=status,
        file=file,
        line=line,
        active=active,
    )


def workflow_files(repo: Path) -> list[Path]:
    workflows = repo / ".github" / "workflows"
    if not workflows.is_dir():
        return []
    return sorted(
        path
        for path in workflows.iterdir()
        if path.is_file() and path.suffix.lower() in {".yml", ".yaml"}
    )


def candidate_foundryup_files(repo: Path) -> list[Path]:
    candidates: list[Path] = []
    candidates.extend(workflow_files(repo))
    scripts = repo / "scripts"
    if scripts.is_dir():
        for root, dirs, files in os.walk(scripts):
            dirs[:] = [name for name in dirs if name not in EXCLUDED_DIRS]
            for filename in files:
                candidates.append(Path(root) / filename)
    for filename in ("Makefile", "makefile", "justfile", "Justfile"):
        path = repo / filename
        if path.is_file():
            candidates.append(path)
    return sorted(set(candidates))


def collect_pins(repo: Path) -> list[ToolchainSource]:
    pins: list[ToolchainSource] = []

    for path in workflow_files(repo):
        text = read_text(path)
        foundry_step_indent: Optional[int] = None
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            indent = len(line) - len(line.lstrip(" "))
            if foundry_step_indent is not None and line_no > 1:
                if indent <= foundry_step_indent and stripped.startswith("- "):
                    foundry_step_indent = None
            if re.search(r"\buses\s*:\s*.*foundry-rs/foundry-toolchain\b", line):
                foundry_step_indent = indent
                continue
            if foundry_step_indent is not None:
                match = re.search(r"\bversion\s*:\s*['\"]?([^'\"\s#]+)", line)
            else:
                match = None
            if match is not None:
                pins.append(
                    make_toolchain_source(
                        "foundry-toolchain",
                        match.group(1),
                        file=relpath(path, repo),
                        line=line_no,
                    )
                )

    foundryup_re = re.compile(
        r"\bfoundryup\b[^\n#]*(?:--install|-i|--version)(?:=|\s+)(['\"]?[^'\"\s;#]+['\"]?)"
    )
    for path in candidate_foundryup_files(repo):
        text = read_text(path)
        for line_no, line in enumerate(text.splitlines(), start=1):
            match = foundryup_re.search(line)
            if match:
                pins.append(
                    make_toolchain_source(
                        "foundryup",
                        match.group(1).strip("'\""),
                        file=relpath(path, repo),
                        line=line_no,
                    )
                )

    for filename in (".foundry-version", "foundry-version"):
        path = repo / filename
        if not path.is_file():
            continue
        for line_no, line in enumerate(read_text(path).splitlines(), start=1):
            value = line.strip()
            if value and not value.startswith("#"):
                pins.append(
                    make_toolchain_source(
                        "version-file",
                        value,
                        file=relpath(path, repo),
                        line=line_no,
                    )
                )
                break
    return pins


def forge_version_from_path() -> ToolchainSource:
    try:
        proc = subprocess.run(
            ["forge", "--version"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ToolchainSource(
            source="path",
            raw=str(exc),
            version=None,
            status="NOT_FOUND",
            active=True,
        )
    raw = (proc.stdout or proc.stderr or "").strip()
    if proc.returncode != 0:
        return ToolchainSource(
            source="path",
            raw=raw or f"forge --version exited {proc.returncode}",
            version=None,
            status="NOT_FOUND",
            active=True,
        )
    source = make_toolchain_source("path", raw, active=True)
    return source


def resolve_toolchain(repo: Path, explicit_version: Optional[str]) -> list[ToolchainSource]:
    pins = collect_pins(repo)
    if explicit_version is not None:
        explicit = make_toolchain_source("flag", explicit_version, active=True)
        return [explicit] + pins
    if pins:
        for pin in pins:
            pin.active = True
        return pins
    return [forge_version_from_path()]


def strip_comments_preserve_strings(src: str) -> str:
    out: list[str] = []
    i = 0
    state = "normal"
    quote = ""
    while i < len(src):
        ch = src[i]
        nxt = src[i + 1] if i + 1 < len(src) else ""
        if state == "normal":
            if ch == "/" and nxt == "/":
                out.extend((" ", " "))
                i += 2
                state = "line_comment"
                continue
            if ch == "/" and nxt == "*":
                out.extend((" ", " "))
                i += 2
                state = "block_comment"
                continue
            if ch in ("'", '"'):
                quote = ch
                state = "string"
            out.append(ch)
            i += 1
            continue
        if state == "line_comment":
            if ch == "\n":
                out.append(ch)
                state = "normal"
            else:
                out.append(" ")
            i += 1
            continue
        if state == "block_comment":
            if ch == "*" and nxt == "/":
                out.extend((" ", " "))
                i += 2
                state = "normal"
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue
        out.append(ch)
        if ch == "\\" and i + 1 < len(src):
            out.append(src[i + 1])
            i += 2
            continue
        if ch == quote:
            state = "normal"
        i += 1
    return "".join(out)


def matching_close(text: str, open_index: int) -> Optional[int]:
    pairs = {"(": ")", "[": "]", "{": "}"}
    opener = text[open_index]
    closer = pairs.get(opener)
    if closer is None:
        return None
    depth = 0
    i = open_index
    quote = ""
    in_string = False
    while i < len(text):
        ch = text[i]
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                in_string = False
            i += 1
            continue
        if ch in ("'", '"'):
            in_string = True
            quote = ch
            i += 1
            continue
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def split_top_level_args(text: str) -> list[str]:
    args: list[str] = []
    start = 0
    depth = 0
    quote = ""
    in_string = False
    for i, ch in enumerate(text):
        if in_string:
            if ch == "\\":
                continue
            if ch == quote:
                in_string = False
            continue
        if ch in ("'", '"'):
            in_string = True
            quote = ch
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(depth - 1, 0)
        elif ch == "," and depth == 0:
            args.append(text[start:i].strip())
            start = i + 1
    tail = text[start:].strip()
    if tail:
        args.append(tail)
    return args


def strip_outer_parens(expr: str) -> str:
    value = expr.strip()
    while value.startswith("("):
        close = matching_close(value, 0)
        if close != len(value) - 1:
            break
        value = value[1:-1].strip()
    return value


def call_args(expr: str, function_re: str) -> Optional[list[str]]:
    value = strip_outer_parens(expr)
    match = re.match(function_re + r"\s*\(", value)
    if not match:
        return None
    open_index = match.end() - 1
    close_index = matching_close(value, open_index)
    if close_index is None:
        return None
    return split_top_level_args(value[open_index + 1 : close_index])


def solidity_files(repo: Path, *, include_dependencies: bool = False) -> list[Path]:
    files: list[Path] = []
    for root, dirs, filenames in os.walk(repo):
        dirs[:] = [
            name
            for name in dirs
            if name != ".git" and (include_dependencies or name not in EXCLUDED_DIRS)
        ]
        for filename in filenames:
            if filename.endswith(".sol"):
                files.append(Path(root) / filename)
    return sorted(files)


def count_params(params: str) -> int:
    if not params.strip():
        return 0
    return len(split_top_level_args(params))


def error_declarations(code: str) -> Iterable[tuple[str, int]]:
    pattern = re.compile(r"\berror\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    for match in pattern.finditer(code):
        open_index = match.end() - 1
        close_index = matching_close(code, open_index)
        if close_index is None:
            continue
        yield match.group(1), count_params(code[open_index + 1 : close_index])


def build_error_index(repo: Path) -> dict[str, list[int]]:
    index: dict[str, list[int]] = {}
    for path in solidity_files(repo, include_dependencies=True):
        code = strip_comments_preserve_strings(read_text(path))
        for name, param_count in error_declarations(code):
            index.setdefault(name, []).append(param_count)
    return index


def selector_error_name(expr: str) -> Optional[str]:
    value = strip_outer_parens(expr)
    ident = r"[A-Za-z_][A-Za-z0-9_]*"
    match = re.fullmatch(rf"(?:{ident}\s*\.\s*)*({ident})\s*\.\s*selector", value)
    if match is None:
        return None
    return match.group(1)


def reference_error_name(expr: str) -> Optional[str]:
    value = strip_outer_parens(expr)
    ident = r"[A-Za-z_][A-Za-z0-9_]*"
    match = re.fullmatch(rf"(?:{ident}\s*\.\s*)*({ident})", value)
    if match is None:
        return None
    return match.group(1)


def string_literal_value(expr: str) -> Optional[str]:
    value = strip_outer_parens(expr).strip()
    match = re.fullmatch(r'(?:unicode)?(["\'])(.*)\1', value, flags=re.DOTALL)
    if match is None:
        return None
    return match.group(2)


def signature_error_arity(expr: str) -> Optional[tuple[str, int]]:
    value = string_literal_value(expr)
    if value is None:
        return None
    match = re.fullmatch(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)\s*", value, flags=re.DOTALL)
    if match is None:
        return None
    return match.group(1), count_params(match.group(2))


def encode_call_arg_count(expr: str) -> Optional[int]:
    value = expr.strip()
    if not value.startswith("("):
        return None
    close_index = matching_close(value, 0)
    if close_index != len(value) - 1:
        return None
    return count_params(value[1:-1])


def arity_relation(passed_arg_count: int, declared_counts: list[int]) -> str:
    if all(passed_arg_count > count for count in declared_counts):
        return "excess"
    if any(passed_arg_count == count for count in declared_counts):
        return "exact"
    if all(passed_arg_count < count for count in declared_counts):
        return "short"
    return "ambiguous"


def arity_finding(
    encoder: str,
    error_name: Optional[str],
    passed_arg_count: Optional[int],
    declared_counts: list[int],
) -> Optional[dict[str, str]]:
    if error_name is None or passed_arg_count is None or not declared_counts:
        subject = error_name or "selector"
        return {
            "id": "EXR-001-ARITY_UNRESOLVED",
            "status": "ARITY_UNRESOLVED",
            "severity": "MEDIUM",
            "detail": f"{encoder} custom-error arity could not be resolved for {subject}",
        }

    relation = arity_relation(passed_arg_count, declared_counts)
    declared = ", ".join(str(count) for count in sorted(set(declared_counts)))
    if relation in {"exact", "short"}:
        return None
    if relation == "ambiguous":
        return {
            "id": "EXR-001-ARITY_AMBIGUOUS",
            "status": "ARITY_AMBIGUOUS",
            "severity": "MEDIUM",
            "detail": (
                f"{encoder} passes {passed_arg_count} argument(s) for {error_name}; "
                f"resolved declarations have {declared} parameter(s)"
            ),
        }
    return {
        "id": "EXR-001-ARITY_EXCESS",
        "status": "",
        "severity": "",
        "detail": (
            f"{encoder} passes {passed_arg_count} argument(s) for {error_name}, "
            f"more than every resolved declaration ({declared})"
        ),
    }


def analyze_expect_revert_arity(
    expr: str, error_index: dict[str, list[int]]
) -> Optional[dict[str, str]]:
    args = call_args(expr, r"abi\s*\.\s*encodeWithSelector")
    if args is not None:
        error_name = selector_error_name(args[0]) if args else None
        declared_counts = error_index.get(error_name, []) if error_name is not None else []
        return arity_finding(
            "abi.encodeWithSelector",
            error_name,
            max(len(args) - 1, 0),
            declared_counts,
        )

    args = call_args(expr, r"abi\s*\.\s*encodeWithSignature")
    if args is not None:
        signature = signature_error_arity(args[0]) if args else None
        if signature is None:
            return arity_finding("abi.encodeWithSignature", None, None, [])
        error_name, declared_count = signature
        return arity_finding(
            "abi.encodeWithSignature",
            error_name,
            max(len(args) - 1, 0),
            [declared_count],
        )

    args = call_args(expr, r"abi\s*\.\s*encodeCall")
    if args is not None:
        error_name = reference_error_name(args[0]) if args else None
        declared_counts = error_index.get(error_name, []) if error_name is not None else []
        passed_arg_count = encode_call_arg_count(args[1]) if len(args) >= 2 else None
        return arity_finding(
            "abi.encodeCall",
            error_name,
            passed_arg_count,
            declared_counts,
        )

    return None


def encoded_error_or_selector(expr: str) -> bool:
    value = strip_outer_parens(expr)
    if call_args(value, r"abi\s*\.\s*encodeWithSelector") is not None:
        return True
    if call_args(value, r"abi\s*\.\s*encodeWithSignature") is not None:
        return True
    if call_args(value, r"abi\s*\.\s*encodeCall") is not None:
        return True
    return selector_error_name(value) is not None


def trailing_bytes_detail(expr: str) -> Optional[str]:
    for encoder, function_re in (
        ("bytes.concat", r"bytes\s*\.\s*concat"),
        ("abi.encodePacked", r"abi\s*\.\s*encodePacked"),
    ):
        args = call_args(expr, function_re)
        if args is not None and len(args) >= 2 and encoded_error_or_selector(args[0]):
            return (
                f"{encoder} appends trailing data after an encoded custom error/selector"
            )
    return None


def find_vm_calls(code: str, name: str) -> Iterable[tuple[int, int, str]]:
    pattern = re.compile(r"\bvm\s*\.\s*" + re.escape(name) + r"\s*\(")
    for match in pattern.finditer(code):
        open_index = match.end() - 1
        close_index = matching_close(code, open_index)
        if close_index is not None:
            yield match.start(), close_index + 1, code[open_index + 1 : close_index]


def line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def snippet_for(original: str, start: int, end: int) -> str:
    snippet = " ".join(original[start:end].strip().split())
    if len(snippet) > 220:
        return snippet[:217] + "..."
    return snippet


def string_literal_bytes(expr: str) -> Optional[int]:
    match = re.match(r'^(?:unicode)?["\'](.*)["\']$', expr.strip(), flags=re.DOTALL)
    if not match:
        return None
    body = match.group(1)
    count = 0
    i = 0
    while i < len(body):
        if body[i] != "\\":
            count += 1
            i += 1
            continue
        if i + 1 >= len(body):
            count += 1
            i += 1
            continue
        esc = body[i + 1]
        if esc == "x" and i + 3 < len(body):
            count += 1
            i += 4
        elif esc == "u" and i + 5 < len(body):
            count += 1
            i += 6
        else:
            count += 1
            i += 2
    return count


def hex_literal_bytes(expr: str) -> Optional[int]:
    value = expr.strip()
    hex_string = re.match(r'^hex["\']([0-9a-fA-F\s]*)["\']$', value, flags=re.DOTALL)
    if hex_string:
        digits = re.sub(r"\s+", "", hex_string.group(1))
        return (len(digits) + 1) // 2
    hex_number = re.match(r"^0x([0-9a-fA-F]+)$", value)
    if hex_number:
        return (len(hex_number.group(1)) + 1) // 2
    return None


def bytes_cast_inner(expr: str, cast: str) -> Optional[str]:
    match = re.match(r"\s*" + re.escape(cast) + r"\s*\(", expr)
    if not match:
        return None
    open_index = match.end() - 1
    close_index = matching_close(expr, open_index)
    if close_index is None:
        return None
    return expr[open_index + 1 : close_index].strip()


def analyze_reason_expr(expr: str) -> Optional[tuple[str, str, bool]]:
    value = strip_outer_parens(expr)
    for cast in ("bytes", "bytes4"):
        inner = bytes_cast_inner(value, cast)
        if inner is None:
            continue
        if cast == "bytes4":
            if re.search(r"\.[A-Za-z_][A-Za-z0-9_]*\s*selector\b", inner):
                return None
            return (
                "EXR-002",
                "bytes4 cast is not obviously a selector; partial revert matching may be ambiguous",
                True,
            )
        inner_result = analyze_reason_expr(inner)
        if inner_result is not None:
            return inner_result

    byte_len = hex_literal_bytes(value)
    if byte_len is not None and byte_len < 4:
        return (
            "EXR-002",
            f"partial revert reason literal is {byte_len} byte(s), shorter than 4 bytes",
            False,
        )
    byte_len = string_literal_bytes(value)
    if byte_len is not None and byte_len < 4:
        return (
            "EXR-002",
            f"partial revert reason literal is {byte_len} byte(s), shorter than 4 bytes",
            False,
        )
    return None


def extract_named_field(expr: str, names: tuple[str, ...]) -> list[str]:
    found: list[str] = []
    name_re = re.compile(r"\b(" + "|".join(re.escape(name) for name in names) + r")\s*:")
    for match in name_re.finditer(expr):
        start = match.end()
        depth = 0
        quote = ""
        in_string = False
        end = len(expr)
        i = start
        while i < len(expr):
            ch = expr[i]
            if in_string:
                if ch == "\\":
                    i += 2
                    continue
                if ch == quote:
                    in_string = False
                i += 1
                continue
            if ch in ("'", '"'):
                in_string = True
                quote = ch
                i += 1
                continue
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    end = i
                    break
                depth -= 1
            elif ch == "," and depth == 0:
                end = i
                break
            i += 1
        found.append(expr[start:end].strip())
    return found


def assume_no_revert_reason_args(body: str) -> list[str]:
    if not re.search(r"\bPotentialRevert\b", body) and not re.search(
        r"\bpartialMatch\s*:\s*true\b", body
    ):
        return []
    if not re.search(r"\bpartialMatch\s*:\s*true\b", body):
        args = split_top_level_args(body)
        if not any(arg.strip() == "true" for arg in args):
            return []
    named = extract_named_field(body, ("revertData", "reason", "data"))
    if named:
        return named
    return [
        arg
        for arg in split_top_level_args(body)
        if arg.strip() not in {"true", "false"} and analyze_reason_expr(arg) is not None
    ]


def finding_severity(
    toolchain_sources: list[ToolchainSource],
    *,
    uncertain: bool = False,
) -> tuple[str, str]:
    if uncertain:
        return "MEDIUM", "UNCERTAIN_PARTIAL_MATCH_REASON"
    statuses = {source.status for source in toolchain_sources}
    if "UNPUBLISHED_1_8_2" in statuses:
        return "HIGH", "TOOLCHAIN_UNPUBLISHED_1_8_2"
    if "AFFECTED" in statuses:
        return "HIGH", "FINDINGS_PRESENT"
    if statuses and all(status == "FIXED" for status in statuses):
        return "INFO", "NOT_AFFECTED_TOOLCHAIN_>=1.8.3"
    return "MEDIUM", "TOOLCHAIN_VERSION_UNPARSEABLE"


def scan_solidity(repo: Path, toolchain_sources: list[ToolchainSource]) -> tuple[list[dict], int]:
    findings: list[dict] = []
    error_index = build_error_index(repo)
    files = [
        path
        for path in solidity_files(repo)
        if path.name.endswith(".t.sol")
        or re.search(
            r"\bvm\s*\.\s*(?:expectRevert|expectPartialRevert|assumeNoRevert)\s*\(",
            strip_comments_preserve_strings(read_text(path)),
        )
    ]
    for path in files:
        original = read_text(path)
        code = strip_comments_preserve_strings(original)

        for start, end, body in find_vm_calls(code, "expectRevert"):
            for arg in split_top_level_args(body):
                trailing_detail = trailing_bytes_detail(arg)
                if trailing_detail is not None:
                    severity, status = finding_severity(toolchain_sources)
                    findings.append(
                        {
                            "id": "EXR-003-TRAILING_BYTES",
                            "severity": severity,
                            "status": status,
                            "file": relpath(path, repo),
                            "line": line_number(code, start),
                            "detail": trailing_detail,
                            "snippet": snippet_for(original, start, end),
                        }
                    )
                    break

                result = analyze_expect_revert_arity(arg, error_index)
                if result is None:
                    continue
                if result["id"] == "EXR-001-ARITY_EXCESS":
                    severity, status = finding_severity(toolchain_sources)
                else:
                    severity = result["severity"]
                    status = result["status"]
                detail = result["detail"]
                findings.append(
                    {
                        "id": result["id"],
                        "severity": severity,
                        "status": status,
                        "file": relpath(path, repo),
                        "line": line_number(code, start),
                        "detail": detail,
                        "snippet": snippet_for(original, start, end),
                    }
                )
                break

        for start, end, body in find_vm_calls(code, "expectPartialRevert"):
            args = split_top_level_args(body)
            if not args:
                continue
            result = analyze_reason_expr(args[0])
            if result is None:
                continue
            _finding_id, detail, uncertain = result
            severity, status = finding_severity(toolchain_sources, uncertain=uncertain)
            findings.append(
                {
                    "id": "EXR-002",
                    "severity": severity,
                    "status": status,
                    "file": relpath(path, repo),
                    "line": line_number(code, start),
                    "detail": detail,
                    "snippet": snippet_for(original, start, end),
                }
            )

        for start, end, body in find_vm_calls(code, "assumeNoRevert"):
            for reason in assume_no_revert_reason_args(body):
                result = analyze_reason_expr(reason)
                if result is None:
                    continue
                _finding_id, detail, uncertain = result
                severity, status = finding_severity(toolchain_sources, uncertain=uncertain)
                findings.append(
                    {
                        "id": "EXR-002",
                        "severity": severity,
                        "status": status,
                        "file": relpath(path, repo),
                        "line": line_number(code, start),
                        "detail": detail,
                        "snippet": snippet_for(original, start, end),
                    }
                )
    return findings, len(files)


def statuses_for(
    repo_exists: bool,
    files_scanned: int,
    toolchain_sources: list[ToolchainSource],
    findings: list[dict],
) -> list[str]:
    statuses: list[str] = []
    if not repo_exists:
        return ["REPO_NOT_FOUND"]
    if files_scanned == 0:
        statuses.append("NO_FOUNDRY_TEST_FILES_SCANNED")

    source_statuses = {source.status for source in toolchain_sources}
    if "NOT_FOUND" in source_statuses:
        statuses.append("TOOLCHAIN_NOT_FOUND")
    if "FLOATING_CHANNEL" in source_statuses:
        statuses.append("TOOLCHAIN_FLOATING_CHANNEL")
    if source_statuses.intersection({"UNPARSEABLE", "NIGHTLY"}):
        statuses.append("TOOLCHAIN_VERSION_UNPARSEABLE")
    if "UNPUBLISHED_1_8_2" in source_statuses:
        statuses.append("TOOLCHAIN_UNPUBLISHED_1_8_2")

    if findings:
        statuses.append("FINDINGS_PRESENT")
        if source_statuses and all(status == "FIXED" for status in source_statuses):
            statuses.append("NOT_AFFECTED_TOOLCHAIN_>=1.8.3")
    if not statuses:
        statuses.append("NO_FINDINGS")
    return statuses


def primary_status(statuses: list[str]) -> str:
    priority = [
        "REPO_NOT_FOUND",
        "NO_FOUNDRY_TEST_FILES_SCANNED",
        "TOOLCHAIN_UNPUBLISHED_1_8_2",
        "TOOLCHAIN_FLOATING_CHANNEL",
        "TOOLCHAIN_VERSION_UNPARSEABLE",
        "TOOLCHAIN_NOT_FOUND",
        "FINDINGS_PRESENT",
        "NOT_AFFECTED_TOOLCHAIN_>=1.8.3",
        "NO_FINDINGS",
    ]
    for status in priority:
        if status in statuses:
            return status
    return statuses[0]


def status_severity(statuses: list[str]) -> str:
    if any(status in ERROR_STATUSES for status in statuses):
        return "ERROR"
    if any(status in HIGH_STATUSES for status in statuses):
        return "HIGH"
    return "INFO"


def build_report(repo: Path, explicit_version: Optional[str]) -> dict:
    repo_exists = repo.is_dir()
    if not repo_exists:
        toolchain_sources: list[ToolchainSource] = []
        findings: list[dict] = []
        files_scanned = 0
    else:
        toolchain_sources = resolve_toolchain(repo, explicit_version)
        findings, files_scanned = scan_solidity(repo, toolchain_sources)

    statuses = statuses_for(repo_exists, files_scanned, toolchain_sources, findings)
    severity = status_severity(statuses)
    high_count = sum(1 for finding in findings if finding["severity"] == "HIGH")
    if severity == "HIGH":
        high_count += sum(1 for status in statuses if status in HIGH_STATUSES)
    error_count = sum(1 for status in statuses if status in ERROR_STATUSES)
    summary = {
        "status": primary_status(statuses),
        "statuses": statuses,
        "status_severity": severity,
        "finding_count": len(findings),
        "high_count": high_count,
        "error_count": error_count,
        "files_scanned": files_scanned,
        "toolchain_sources": [source.to_json() for source in toolchain_sources],
    }
    errors = (
        ["no Foundry test files found"]
        if "NO_FOUNDRY_TEST_FILES_SCANNED" in statuses
        else []
    )
    return {
        "schema": "openwatch.findings.v1",
        "status": summary["status"],
        "summary": summary,
        "findings": findings,
        "errors": errors,
    }


def summary_block(summary: dict) -> str:
    return (
        "=== SUMMARY ===\n"
        + json.dumps(summary, sort_keys=True, indent=2)
        + "\n=== /SUMMARY ==="
    )


def emit_human(report: dict) -> str:
    block = summary_block(report["summary"])
    lines = [block, ""]
    findings = report["findings"]
    if findings:
        lines.append("Findings:")
        for finding in findings:
            lines.append(
                "{severity} {id} {file}:{line} {status} - {detail}".format(**finding)
            )
            lines.append(f"  {finding['snippet']}")
    else:
        lines.append("Findings: none")
    lines.extend(["", block])
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    repo = Path(args.repo_path).expanduser().resolve()
    report = build_report(repo, args.forge_version)
    if args.human:
        print(emit_human(report))
    else:
        print(json.dumps(report, sort_keys=True, indent=2))
    summary = report["summary"]
    if summary["status"] in {"REPO_NOT_FOUND", "NO_FOUNDRY_TEST_FILES_SCANNED"}:
        return 2
    enforce_failure = summary["high_count"] > 0 or summary["error_count"] > 0
    return 1 if args.enforce and enforce_failure else 0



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
