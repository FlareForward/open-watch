#!/usr/bin/env python3
"""Offline Solidity detector for sign-flip cast direction reversals."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


DETECTOR = "sign-flip-cast-direction-reversal-audit"
SCHEMA = "openwatch.findings.v1"

COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.M,
)
FUNCTION_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
TYPE_RE = re.compile(r"^(?P<kind>u?int)(?P<width>\d{0,3})$")
CAST_RE = re.compile(r"\b(?P<type>u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?)\s*\(")
IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
DECL_RE = re.compile(
    r"\b(?P<type>u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?)"
    r"(?:\s+(?:memory|storage|calldata))?\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b"
)
ASSIGN_RE = re.compile(
    r"(?P<lhs>[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]+\])?(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)?)\s*=\s*(?P<rhs>[^;]+);",
    re.S,
)
DECL_ASSIGN_RE = re.compile(
    r"\b(?:u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?|var)\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<rhs>[^;]+);",
    re.S,
)
STATE_DECL_RE = re.compile(
    r"\b(?P<type>mapping\s*\([^;]+?\)|u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?)"
    r"\s+(?:(?:public|private|internal|external|constant|immutable|override)\s+)*"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b[^;]*;",
    re.S,
)
COMPOUND_RE = re.compile(
    r"(?P<lhs>[A-Za-z_][A-Za-z0-9_]*(?:\s*\[[^\]]+\])?(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)?)\s*(?P<op>\+=|-=)\s*(?P<rhs>[^;]+);",
    re.S,
)
IF_RE = re.compile(r"\bif\s*\(")
SAFECAST_RE = re.compile(r"\bSafeCast\s*\.\s*to(?:U?Int|Uint|Int)\d*\s*\(", re.S)

EXCLUDED_DIRS = {
    ".git",
    "node_modules",
    "out",
    "cache",
    "artifacts",
    "broadcast",
    "coverage",
    "lib",
}
RESERVED_NAMES = {
    "if",
    "for",
    "while",
    "return",
    "require",
    "assert",
    "revert",
    "emit",
    "type",
    "SafeCast",
    "uint",
    "int",
    "uint8",
    "uint16",
    "uint32",
    "uint64",
    "uint96",
    "uint128",
    "uint256",
    "int8",
    "int16",
    "int32",
    "int64",
    "int96",
    "int128",
    "int256",
    "msg",
    "block",
    "tx",
    "true",
    "false",
}
VALUE_NAME_RE = re.compile(
    r"(?:amount|balance|delta|value|reserve|ledger|credit|debit|asset|share|supply|debt|"
    r"payout|flow|fund|payment|pay|fee|owed|due|qty|quantity|withdraw|deposit|mint|burn|give)",
    re.I,
)
ACCOUNTING_NAME_RE = re.compile(
    r"(?:balance|balances|reserve|reserves|ledger|ledgers|credit|credits|debit|debits|debt|debts|"
    r"asset|assets|share|shares|supply|vault|pool|escrow|accounting|funds|allowance)",
    re.I,
)
DIRECTIONAL_CALLS = {
    "transfer",
    "transferFrom",
    "safeTransfer",
    "safeTransferFrom",
    "send",
    "call",
    "give",
    "withdraw",
    "withdrawTo",
    "deposit",
    "pay",
    "payout",
    "refund",
    "collect",
    "claim",
    "claimTo",
    "mint",
    "burn",
    "move",
}


@dataclass(frozen=True)
class IntType:
    signed: bool
    width: int

    @property
    def name(self) -> str:
        return f"{'int' if self.signed else 'uint'}{self.width}"


@dataclass(frozen=True)
class FunctionBlock:
    name: str
    start: int
    header_start: int
    body_start: int
    end: int
    header: str
    body: str


@dataclass(frozen=True)
class Statement:
    kind: str
    start: int
    end: int
    text: str


@dataclass
class CastSite:
    function: FunctionBlock
    file: Path
    body_start: int
    start: int
    end: int
    cast_expr: str
    dest_type: IntType
    source_type: IntType
    source_var: str
    names: set[str] = field(default_factory=set)


def blank_preserving_newlines(match: re.Match[str]) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def strip_comments_and_strings(text: str) -> str:
    return COMMENT_OR_STRING_RE.sub(blank_preserving_newlines, text)


def compact(text: str, limit: int = 220) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def find_matching_pair(text: str, open_index: int, open_char: str, close_char: str) -> int:
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == open_char:
            depth += 1
        elif char == close_char:
            depth -= 1
            if depth == 0:
                return index
    return -1


def parse_int_type(name: str) -> IntType | None:
    match = TYPE_RE.match(name.strip())
    if not match:
        return None
    width_text = match.group("width")
    width = int(width_text) if width_text else 256
    if width < 8 or width > 256 or width % 8 != 0:
        return None
    return IntType(signed=match.group("kind") == "int", width=width)


def extract_functions(code: str) -> list[FunctionBlock]:
    functions: list[FunctionBlock] = []
    for match in FUNCTION_RE.finditer(code):
        params_open = code.find("(", match.start())
        params_close = find_matching_pair(code, params_open, "(", ")")
        if params_close == -1:
            continue
        brace = code.find("{", params_close)
        semicolon = code.find(";", params_close)
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue
        end = find_matching_pair(code, brace, "{", "}")
        if end == -1:
            continue
        functions.append(
            FunctionBlock(
                name=match.group("name"),
                start=match.start(),
                header_start=match.start(),
                body_start=brace + 1,
                end=end,
                header=code[match.start() : brace],
                body=code[brace + 1 : end],
            )
        )
    return functions


def blank_ranges(text: str, ranges: list[tuple[int, int]]) -> str:
    chars = list(text)
    for start, end in ranges:
        for index in range(start, min(end, len(chars))):
            if chars[index] != "\n":
                chars[index] = " "
    return "".join(chars)


def extract_state_vars(code: str, functions: list[FunctionBlock]) -> set[str]:
    contract_level = blank_ranges(code, [(fn.header_start, fn.end + 1) for fn in functions])
    return {match.group("name") for match in STATE_DECL_RE.finditer(contract_level)}


def parse_parameters(header: str) -> dict[str, IntType]:
    params: dict[str, IntType] = {}
    paren = header.find("(")
    close = find_matching_pair(header, paren, "(", ")") if paren != -1 else -1
    if paren == -1 or close == -1:
        return params
    chunk = header[paren + 1 : close]
    for raw_part in split_top_level_commas(chunk):
        tokens = [tok for tok in re.split(r"\s+", raw_part.strip()) if tok]
        if len(tokens) < 2:
            continue
        name = tokens[-1]
        typ = parse_int_type(tokens[0])
        if typ and IDENT_RE.fullmatch(name):
            params[name] = typ
    return params


def split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    start = 0
    depth = 0
    for index, char in enumerate(text):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    return parts


def extract_declared_types(fn: FunctionBlock) -> dict[str, IntType]:
    types = parse_parameters(fn.header)
    for match in DECL_RE.finditer(fn.body):
        typ = parse_int_type(match.group("type"))
        name = match.group("name")
        if typ and name not in RESERVED_NAMES:
            types[name] = typ
    return types


def unwrap_outer_parens(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")"):
        close = find_matching_pair(expr, 0, "(", ")")
        if close != len(expr) - 1:
            break
        expr = expr[1:-1].strip()
    return expr


def first_identifier(expr: str) -> str | None:
    for match in IDENT_RE.finditer(expr):
        name = match.group(0)
        if name not in RESERVED_NAMES:
            return name
    return None


def infer_expression_type(expr: str, declared: dict[str, IntType]) -> tuple[IntType | None, str | None]:
    expr = unwrap_outer_parens(expr)
    while expr.startswith(("+", "-")):
        expr = unwrap_outer_parens(expr[1:])
    cast_match = CAST_RE.match(expr)
    if cast_match:
        open_index = cast_match.end() - 1
        close_index = find_matching_pair(expr, open_index, "(", ")")
        if close_index == len(expr) - 1:
            inner_type = parse_int_type(cast_match.group("type"))
            source_type, source_var = infer_expression_type(expr[open_index + 1 : close_index], declared)
            return inner_type, source_var
    name = first_identifier(expr)
    return (declared.get(name), name) if name else (None, None)


def is_relevant_cast(dest: IntType, source: IntType) -> bool:
    return dest.signed != source.signed or dest.width < source.width


def find_casts(fn: FunctionBlock, file_path: Path, declared: dict[str, IntType]) -> list[CastSite]:
    casts: list[CastSite] = []
    for match in CAST_RE.finditer(fn.body):
        dest_type = parse_int_type(match.group("type"))
        if not dest_type:
            continue
        open_index = match.end() - 1
        close_index = find_matching_pair(fn.body, open_index, "(", ")")
        if close_index == -1:
            continue
        arg = fn.body[open_index + 1 : close_index]
        source_type, source_var = infer_expression_type(arg, declared)
        if not source_type or not source_var:
            continue
        if not is_relevant_cast(dest_type, source_type):
            continue
        cast_expr = fn.body[match.start() : close_index + 1]
        casts.append(
            CastSite(
                function=fn,
                file=file_path,
                body_start=fn.body_start,
                start=match.start(),
                end=close_index + 1,
                cast_expr=compact(cast_expr),
                dest_type=dest_type,
                source_type=source_type,
                source_var=source_var,
            )
        )
    return casts


def iter_statements(body: str) -> list[Statement]:
    statements: list[Statement] = []
    for match in IF_RE.finditer(body):
        open_index = match.end() - 1
        close_index = find_matching_pair(body, open_index, "(", ")")
        if close_index != -1:
            statements.append(Statement("if", match.start(), close_index + 1, body[match.start() : close_index + 1]))
    start = 0
    for index, char in enumerate(body):
        if char == ";":
            chunk = body[start : index + 1]
            chunk_start = start
            while chunk and chunk[0] in "{}\n\r\t ":
                chunk = chunk[1:]
                chunk_start += 1
            if chunk.strip():
                statements.append(Statement("stmt", chunk_start, index + 1, chunk))
            start = index + 1
    statements.sort(key=lambda item: (item.start, item.end))
    return statements


def contains_name(text: str, name: str) -> bool:
    return re.search(rf"\b{re.escape(name)}\b", text) is not None


def references_cast_result(text: str, cast: CastSite) -> bool:
    if cast.cast_expr and cast.cast_expr in compact(text, limit=10_000):
        return True
    return any(contains_name(text, name) for name in cast.names)


def statement_has_cast_text(statement: Statement, cast: CastSite) -> bool:
    return statement.start <= cast.start < statement.end or cast.cast_expr in compact(statement.text, limit=10_000)


def lhs_base(lhs: str) -> str:
    match = IDENT_RE.search(lhs)
    return match.group(0) if match else lhs.strip()


def is_accounting_lhs(lhs: str, state_vars: set[str]) -> bool:
    base = lhs_base(lhs)
    return bool(ACCOUNTING_NAME_RE.search(lhs)) or base in state_vars and bool(ACCOUNTING_NAME_RE.search(base))


def add_assignment_aliases(statement: str, cast: CastSite) -> None:
    decl = DECL_ASSIGN_RE.search(statement)
    if decl and (references_cast_result(decl.group("rhs"), cast) or cast.cast_expr in compact(decl.group("rhs"), 10_000)):
        cast.names.add(decl.group("name"))
        return
    assignment = ASSIGN_RE.search(statement)
    if not assignment:
        return
    prefix = statement[: assignment.start("rhs")]
    if prefix.rstrip().endswith(("<", ">", "!", "=")):
        return
    if references_cast_result(assignment.group("rhs"), cast) or cast.cast_expr in compact(assignment.group("rhs"), 10_000):
        cast.names.add(lhs_base(assignment.group("lhs")))


def sign_branch_sink(statement: Statement, cast: CastSite) -> str | None:
    if statement.kind != "if" or not references_cast_result(statement.text, cast):
        return None
    condition = statement.text
    for name in cast.names:
        sign_patterns = [
            rf"\b{re.escape(name)}\b\s*<\s*0\b",
            rf"\b0\b\s*>\s*\b{re.escape(name)}\b",
            rf"\b{re.escape(name)}\b\s*<=\s*-1\b",
            rf"\b-1\b\s*>=\s*\b{re.escape(name)}\b",
        ]
        if any(re.search(pattern, condition) for pattern in sign_patterns):
            return compact(statement.text)
    if cast.cast_expr in compact(condition, 10_000) and re.search(r"<\s*0\b|\b0\b\s*>", condition):
        return compact(statement.text)
    return None


def accounting_sink(statement: Statement, cast: CastSite, state_vars: set[str]) -> str | None:
    if not references_cast_result(statement.text, cast):
        return None
    for match in COMPOUND_RE.finditer(statement.text):
        lhs = match.group("lhs")
        if is_accounting_lhs(lhs, state_vars) and references_cast_result(match.group("rhs"), cast):
            return compact(f"{lhs} {match.group('op')} {match.group('rhs')}")
    for match in ASSIGN_RE.finditer(statement.text):
        lhs = match.group("lhs")
        rhs = match.group("rhs")
        if is_accounting_lhs(lhs, state_vars) and references_cast_result(rhs, cast):
            return compact(f"{lhs} = {rhs}")
    return None


def directional_call_sink(statement: Statement, cast: CastSite) -> str | None:
    text = statement.text.strip()
    if not references_cast_result(text, cast):
        return None
    if text.startswith("emit "):
        return None
    call_value = re.search(r"\.call\s*\{\s*value\s*:\s*(?P<value>[^}]+)\}\s*\(", text, re.S)
    if call_value and references_cast_result(call_value.group("value"), cast):
        return compact(".call{value: " + call_value.group("value") + "}")
    for match in re.finditer(r"(?:\b[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", text):
        name = match.group("name")
        if name not in DIRECTIONAL_CALLS:
            continue
        open_index = match.end() - 1
        close_index = find_matching_pair(text, open_index, "(", ")")
        if close_index == -1:
            continue
        args = text[open_index + 1 : close_index]
        if references_cast_result(args, cast):
            return compact(text[match.start() : close_index + 1])
    return None


def find_direction_sink(cast: CastSite, statements: list[Statement], state_vars: set[str]) -> str | None:
    for statement in statements:
        if statement.end < cast.start:
            continue
        if statement_has_cast_text(statement, cast):
            add_assignment_aliases(statement.text, cast)
        elif references_cast_result(statement.text, cast):
            add_assignment_aliases(statement.text, cast)
        sink = sign_branch_sink(statement, cast)
        if sink:
            return sink
        sink = accounting_sink(statement, cast, state_vars)
        if sink:
            return sink
        sink = directional_call_sink(statement, cast)
        if sink:
            return sink
    return None


def source_guarded_by_safecast(prior: str, source_var: str, dest: IntType) -> bool:
    for match in SAFECAST_RE.finditer(prior):
        open_index = match.end() - 1
        close_index = find_matching_pair(prior, open_index, "(", ")")
        if close_index == -1:
            continue
        call = prior[match.start() : close_index + 1]
        if contains_name(call, source_var) and dest.name.lower() in call.lower():
            return True
    return False


def has_upper_bound(prior: str, source_var: str, dest: IntType) -> bool:
    bound_terms = [
        rf"type\s*\(\s*{re.escape(dest.name)}\s*\)\s*\.\s*max",
        rf"MAX_{'INT' if dest.signed else 'UINT'}_{dest.width}",
        rf"{'INT' if dest.signed else 'UINT'}{dest.width}_MAX",
        rf"max{dest.name}",
    ]
    for term in bound_terms:
        direct = rf"\b{re.escape(source_var)}\b\s*<=\s*(?:u?int\d*\s*\()?[^;\n)]*{term}"
        reverse = rf"{term}[^;\n)]*\s*>=\s*\b{re.escape(source_var)}\b"
        if re.search(direct, prior, re.I) or re.search(reverse, prior, re.I):
            return True
    return False


def has_nonnegative_bound(prior: str, source_var: str) -> bool:
    patterns = [
        rf"\b{re.escape(source_var)}\b\s*>=\s*0\b",
        rf"\b0\b\s*<=\s*\b{re.escape(source_var)}\b",
        rf"\b{re.escape(source_var)}\b\s*>\s*-1\b",
        rf"\b-1\b\s*<\s*\b{re.escape(source_var)}\b",
    ]
    return any(re.search(pattern, prior) for pattern in patterns)


def has_preceding_guard(body: str, cast: CastSite) -> bool:
    prior = body[: cast.start]
    if source_guarded_by_safecast(prior, cast.source_var, cast.dest_type):
        return True
    if cast.source_type.signed and not cast.dest_type.signed:
        if not has_nonnegative_bound(prior, cast.source_var):
            return False
        if cast.dest_type.width < cast.source_type.width:
            return has_upper_bound(prior, cast.source_var, cast.dest_type)
        return True
    if has_upper_bound(prior, cast.source_var, cast.dest_type):
        return True
    if not cast.source_type.signed and cast.dest_type.signed:
        return False
    if cast.dest_type.width < cast.source_type.width:
        return False
    return False


def source_looks_value_bearing(cast: CastSite, sink: str) -> bool:
    return bool(VALUE_NAME_RE.search(cast.source_var) or VALUE_NAME_RE.search(sink))


def analyze_file(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    code = strip_comments_and_strings(raw)
    functions = extract_functions(code)
    state_vars = extract_state_vars(code, functions)
    findings: list[dict[str, Any]] = []
    for fn in functions:
        declared = extract_declared_types(fn)
        casts = find_casts(fn, path, declared)
        statements = iter_statements(fn.body)
        for cast in casts:
            sink = find_direction_sink(cast, statements, state_vars)
            if not sink:
                continue
            if not source_looks_value_bearing(cast, sink):
                continue
            if has_preceding_guard(fn.body, cast):
                continue
            findings.append(
                {
                    "file": str(path),
                    "line": line_for(raw, cast.body_start + cast.start),
                    "function": fn.name,
                    "cast_expr": cast.cast_expr,
                    "source_var": cast.source_var,
                    "source_type": cast.source_type.name,
                    "dest_type": cast.dest_type.name,
                    "direction_sink": sink,
                    "missing_guard": True,
                    "why": (
                        f"Function `{fn.name}` casts `{cast.cast_expr}` from `{cast.source_type.name}` "
                        f"to `{cast.dest_type.name}` before {sink} without a range guard, so wrapping "
                        "or truncation can reverse the value's accounting direction."
                    ),
                    "severity": "HIGH",
                }
            )
    return findings


def iter_solidity_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            for child in path.rglob("*.sol"):
                if any(part in EXCLUDED_DIRS for part in child.parts):
                    continue
                files.append(child)
        elif path.is_file() and path.suffix == ".sol":
            files.append(path)
    return sorted(files)


def build_report(paths: list[Path]) -> dict[str, Any]:
    files = iter_solidity_files(paths)
    findings: list[dict[str, Any]] = []
    for file_path in files:
        findings.extend(analyze_file(file_path))
    findings.sort(key=lambda finding: (finding.get("file", ""), finding.get("line", 0), finding.get("function", "")))
    errors = [] if files else ["no Solidity files found"]
    return {
        "schema": SCHEMA,
        "detector": DETECTOR,
        "status": "error" if errors else ("review-needed" if findings else "pass"),
        "findings": findings,
        "errors": errors,
        "summary": {"files_scanned": len(files), "finding_count": len(findings)},
    }


def write_report(report: dict[str, Any], report_path: Path) -> None:
    resolved = report_path.expanduser().resolve(strict=False)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    resolved.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detect Solidity sign-flip cast direction reversals.")
    parser.add_argument("paths", nargs="+", help="Solidity files or directories to audit")
    parser.add_argument("--report", help="Optional path for the JSON report")
    args = parser.parse_args(argv)

    paths = [Path(raw).expanduser() for raw in args.paths]
    report = build_report(paths)
    output = json.dumps(report, indent=2, sort_keys=True)
    print(output)

    if args.report:
        write_report(report, Path(args.report))

    if report["errors"]:
        return 2

    severe = any(finding.get("severity") in {"HIGH", "CRITICAL"} for finding in report["findings"])
    return 2 if severe else 0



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
