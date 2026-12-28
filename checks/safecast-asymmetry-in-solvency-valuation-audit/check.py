#!/usr/bin/env python3
from __future__ import annotations

import argparse
import bisect
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional


SCHEMA = "openwatch.findings.v1"
RULE_ID = "SOL-SAFECAST-ASYMMETRY-SOLVENCY-VALUATION"
NO_SOLIDITY_FILES_FOUND = "NO_SOLIDITY_FILES_FOUND"
UNPARSEABLE = "UNPARSEABLE"
OK = "OK"

PATH_PARTS_FOR_EXCLUSION = {"test", "tests", "mock", "mocks", "script"}
DATA_LOCATIONS = {"memory", "storage", "calldata"}
TYPE_QUALIFIERS = {
    "payable",
    "indexed",
    "public",
    "private",
    "internal",
    "external",
    "constant",
    "immutable",
}

IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
TYPE_TOKEN = rf"(?:u?int(?:\d{{0,3}})?|address|{IDENT}(?:\.{IDENT})?)"
TYPE_WITH_ARRAY = rf"{TYPE_TOKEN}(?:\s*\[[^\]]*\])*"

RAW_CAST_HEAD = re.compile(rf"(?<![A-Za-z0-9_.$])(?P<typ>u?int(?:\d{{0,3}})?)\s*\(")
CHECKED_CAST_HEAD = re.compile(r"\bSafeCast\s*\.\s*to(?P<sign>Uint|Int)(?P<bits>\d{1,3})\s*\(")
DECL_ASSIGN = re.compile(
    rf"\b(?P<decl_type>{TYPE_WITH_ARRAY})\s+"
    rf"(?:(?:memory|storage|calldata)\s+)?"
    rf"(?P<name>{IDENT})\s*=\s*(?P<rhs>.*?)\s*;\s*$",
    re.S,
)
DECL_ANY = re.compile(
    rf"\b(?P<decl_type>{TYPE_WITH_ARRAY})\s+"
    rf"(?:(?:memory|storage|calldata)\s+)?"
    rf"(?P<name>{IDENT})\b",
    re.S,
)
ASSIGN_ANY = re.compile(
    rf"(?<![=!<>])\b(?P<name>{IDENT})\s*=\s*(?P<rhs>.*?)\s*;\s*$",
    re.S,
)
STRUCT_HEAD = re.compile(rf"\bstruct\s+(?P<name>{IDENT})\s*\{{")
FUNCTION_HEAD = re.compile(rf"\bfunction\s*(?P<name>{IDENT})?\s*\(")

VALUATION_PATTERNS = {
    "cash": r"\bcash\b",
    "collateral": r"collateral",
    "conversion": r"convert|conversion",
    "currency": r"currenc",
    "debt": r"\bdebt",
    "denominated": r"denominat",
    "eth": r"\beth\b",
    "haircut": r"haircut",
    "health": r"\bhealth\b",
    "liability": r"liabil",
    "liquidation": r"liquidat",
    "margin": r"\bmargin\b",
    "oracle": r"oracle",
    "rate": r"\brate\b|\brates\b",
    "requirement": r"requirement",
    "risk": r"\brisk\b",
    "settlement": r"settle|settlement",
    "solvency": r"solven",
    "valuation": r"valuat|\bvalue\b",
}


@dataclass
class TypeRef:
    name: str
    kind: str
    width: Optional[int] = None
    signed: Optional[bool] = None
    struct_name: Optional[str] = None
    is_array: bool = False


@dataclass
class RawCast:
    assigned_to: Optional[str]
    line: int
    target_type: str
    operand: str
    statement: str


@dataclass
class CheckedCast:
    line: int
    target_type: str
    expression: str


@dataclass
class Taint:
    origin: RawCast
    arithmetic_seen: bool


@dataclass
class Statement:
    text: str
    start: int
    end: int


@dataclass
class FunctionRegion:
    name: str
    start: int
    body_start: int
    end: int
    params: str


class SolidityParseError(Exception):
    pass


def strip_comments_and_strings(source: str) -> str:
    out: list[str] = []
    i = 0
    n = len(source)
    state = "code"
    quote = ""
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                out.extend("  ")
                i += 2
                state = "line_comment"
                continue
            if ch == "/" and nxt == "*":
                out.extend("  ")
                i += 2
                state = "block_comment"
                continue
            if ch in {"'", '"'}:
                quote = ch
                out.append(" ")
                i += 1
                state = "string"
                continue
            out.append(ch)
            i += 1
            continue
        if state == "line_comment":
            if ch == "\n":
                out.append("\n")
                state = "code"
            else:
                out.append(" ")
            i += 1
            continue
        if state == "block_comment":
            if ch == "*" and nxt == "/":
                out.extend("  ")
                i += 2
                state = "code"
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue
        if state == "string":
            if ch == "\\" and i + 1 < n:
                out.extend("  ")
                i += 2
                continue
            out.append("\n" if ch == "\n" else " ")
            if ch == quote:
                state = "code"
            i += 1
            continue
    return "".join(out)


def line_starts_for(source: str) -> list[int]:
    starts = [0]
    for match in re.finditer("\n", source):
        starts.append(match.end())
    return starts


def line_for_offset(starts: list[int], offset: int) -> int:
    return bisect.bisect_right(starts, offset)


def find_matching(text: str, open_pos: int, opener: str = "(", closer: str = ")") -> int:
    depth = 0
    for i in range(open_pos, len(text)):
        ch = text[i]
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return i
    raise SolidityParseError(f"unmatched {opener}")


def validate_balanced_units(text: str, starts: list[int]) -> Optional[str]:
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[tuple[str, int]] = []
    for i, ch in enumerate(text):
        if ch in "([{":
            stack.append((ch, i))
        elif ch in ")]}":
            if not stack or stack[-1][0] != pairs[ch]:
                return f"unmatched {ch} at line {line_for_offset(starts, i)}"
            stack.pop()
    if stack:
        ch, pos = stack[-1]
        return f"unclosed {ch} at line {line_for_offset(starts, pos)}"
    return None


def collapse_ws(text: str, limit: int = 180) -> str:
    compact = re.sub(r"\s+", " ", text).strip()
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3].rstrip() + "..."


def _identifier_pattern(name: str) -> str:
    return rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])"


def _has_checked_unchecked_copresence(expression: str, name: str) -> bool:
    return bool(re.search(_identifier_pattern(name), expression))


def strip_outer_parens(expr: str) -> str:
    expr = expr.strip()
    changed = True
    while changed and expr.startswith("(") and expr.endswith(")"):
        changed = False
        try:
            if find_matching(expr, 0) == len(expr) - 1:
                expr = expr[1:-1].strip()
                changed = True
        except SolidityParseError:
            return expr
    return expr


def parse_type_ref(token: str) -> Optional[TypeRef]:
    token = re.sub(r"\s+", "", token.strip())
    is_array = bool(re.search(r"\[[^\]]*\]", token))
    base = re.sub(r"\[[^\]]*\]", "", token)
    numeric = re.fullmatch(r"(u?int)(\d*)", base)
    if numeric:
        family = numeric.group(1)
        bits = int(numeric.group(2) or "256")
        if bits < 8 or bits > 256 or bits % 8 != 0:
            return None
        return TypeRef(
            name=family + (numeric.group(2) or ""),
            kind="int" if family == "int" else "uint",
            width=bits,
            signed=(family == "int"),
            is_array=is_array,
        )
    if base == "address":
        return TypeRef(name=base, kind="address", width=160, signed=False, is_array=is_array)
    if "." in base or (base[:1].isupper()):
        return TypeRef(name=base, kind="struct", struct_name=base.split(".")[-1], is_array=is_array)
    return None


def split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    start = 0
    paren = bracket = 0
    for i, ch in enumerate(text):
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket -= 1
        elif ch == "," and paren == 0 and bracket == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return parts


def parse_params(params: str) -> dict[str, TypeRef]:
    env: dict[str, TypeRef] = {}
    for raw in split_top_level_commas(params):
        part = raw.strip()
        if not part:
            continue
        tokens = [tok for tok in re.split(r"\s+", part) if tok and tok not in DATA_LOCATIONS and tok not in TYPE_QUALIFIERS]
        if len(tokens) < 2:
            continue
        name = tokens[-1]
        type_text = "".join(tokens[:-1])
        type_ref = parse_type_ref(type_text)
        if type_ref and re.fullmatch(IDENT, name):
            env[name] = type_ref
    return env


def parse_structs(code: str) -> dict[str, dict[str, TypeRef]]:
    structs: dict[str, dict[str, TypeRef]] = {}
    for match in STRUCT_HEAD.finditer(code):
        try:
            close = find_matching(code, match.end() - 1, "{", "}")
        except SolidityParseError:
            continue
        body = code[match.end() : close]
        fields: dict[str, TypeRef] = {}
        for statement in body.split(";"):
            field = DECL_ANY.search(statement + ";")
            if not field:
                continue
            type_ref = parse_type_ref(field.group("decl_type"))
            name = field.group("name")
            if type_ref:
                fields[name] = type_ref
        structs[match.group("name")] = fields
    return structs


def parse_functions(code: str) -> list[FunctionRegion]:
    functions: list[FunctionRegion] = []
    for match in FUNCTION_HEAD.finditer(code):
        open_paren = code.find("(", match.start())
        try:
            close_paren = find_matching(code, open_paren)
        except SolidityParseError:
            raise
        semi = code.find(";", close_paren)
        brace = code.find("{", close_paren)
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        try:
            end = find_matching(code, brace, "{", "}") + 1
        except SolidityParseError:
            raise
        functions.append(
            FunctionRegion(
                name=match.group("name") or "<fallback>",
                start=match.start(),
                body_start=brace + 1,
                end=end,
                params=code[open_paren + 1 : close_paren],
            )
        )
    return functions


def iter_statements(code: str, start: int, end: int) -> Iterable[Statement]:
    statement_start = start
    paren = bracket = 0
    for i in range(start, end):
        ch = code[i]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(paren - 1, 0)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(bracket - 1, 0)
        elif ch == ";" and paren == 0 and bracket == 0:
            yield Statement(code[statement_start : i + 1], statement_start, i + 1)
            statement_start = i + 1


def expression_has_arithmetic(expr: str) -> bool:
    return bool(
        re.search(r"\.\s*(?:add|sub|mul|div|mod)\s*\(", expr)
        or re.search(r"(?<![<>=!])[-+*/%](?![=>])", expr)
    )


def integer_literal_value(expr: str) -> Optional[int]:
    cleaned = strip_outer_parens(expr).replace("_", "")
    if re.fullmatch(r"0[xX][0-9A-Fa-f]+", cleaned):
        return int(cleaned, 16)
    if re.fullmatch(r"\d+", cleaned):
        return int(cleaned, 10)
    return None


def full_outer_raw_cast(expr: str) -> Optional[TypeRef]:
    expr = strip_outer_parens(expr)
    match = RAW_CAST_HEAD.match(expr)
    if not match:
        return None
    try:
        close = find_matching(expr, match.end() - 1)
    except SolidityParseError:
        return None
    if expr[close + 1 :].strip():
        return None
    return parse_type_ref(match.group("typ"))


def infer_expr_type(expr: str, env: dict[str, TypeRef], structs: dict[str, dict[str, TypeRef]]) -> Optional[TypeRef]:
    expr = strip_outer_parens(expr)
    cast_type = full_outer_raw_cast(expr)
    if cast_type:
        return cast_type
    if re.fullmatch(IDENT, expr):
        return env.get(expr)
    member = re.fullmatch(rf"(?P<owner>{IDENT})\.(?P<field>{IDENT})(?:\s*\[[^\]]+\])?", expr)
    if member:
        owner_type = env.get(member.group("owner"))
        if owner_type and owner_type.kind == "struct" and owner_type.struct_name in structs:
            field_type = structs[owner_type.struct_name].get(member.group("field"))
            if field_type:
                return field_type
    return None


def source_fits_target(source: Optional[TypeRef], target: TypeRef) -> bool:
    if not source or source.width is None or target.width is None:
        return False
    if source.kind == "address" and target.kind == "uint":
        return source.width <= target.width
    if source.kind not in {"uint", "int"} or target.kind not in {"uint", "int"}:
        return False
    if target.kind == "uint":
        return source.kind == "uint" and source.width <= target.width
    if source.kind == "int":
        return source.width <= target.width
    return source.width < target.width


def literal_fits_target(value: Optional[int], target: TypeRef) -> bool:
    if value is None or target.width is None:
        return False
    if target.kind == "uint":
        return 0 <= value <= (2**target.width - 1)
    if target.kind == "int":
        return -(2 ** (target.width - 1)) <= value <= (2 ** (target.width - 1) - 1)
    return False


def is_address_conversion_idiom(target: TypeRef, operand: str, container: str) -> bool:
    if target.kind != "uint" or target.width != 160:
        return False
    inner = strip_outer_parens(operand)
    if full_outer_raw_cast(inner) and full_outer_raw_cast(inner).name == "uint256":
        return True
    return bool(re.search(r"\baddress\s*\(\s*uint160\s*\(", container))


def is_risky_raw_cast(
    target: TypeRef,
    operand: str,
    container: str,
    env: dict[str, TypeRef],
    structs: dict[str, dict[str, TypeRef]],
) -> bool:
    if target.kind not in {"uint", "int"} or target.width is None or target.width >= 256:
        return False
    if is_address_conversion_idiom(target, operand, container):
        return False
    if literal_fits_target(integer_literal_value(operand), target):
        return False
    source = infer_expr_type(operand, env, structs)
    if source_fits_target(source, target):
        return False
    return True


def find_raw_casts(
    expression: str,
    absolute_offset: int,
    assigned_to: Optional[str],
    starts: list[int],
    env: dict[str, TypeRef],
    structs: dict[str, dict[str, TypeRef]],
) -> list[RawCast]:
    casts: list[RawCast] = []
    for match in RAW_CAST_HEAD.finditer(expression):
        target = parse_type_ref(match.group("typ"))
        if not target:
            continue
        open_paren = match.end() - 1
        close_paren = find_matching(expression, open_paren)
        operand = expression[open_paren + 1 : close_paren]
        if is_risky_raw_cast(target, operand, expression, env, structs):
            casts.append(
                RawCast(
                    assigned_to=assigned_to,
                    line=line_for_offset(starts, absolute_offset + match.start()),
                    target_type=target.name,
                    operand=collapse_ws(operand),
                    statement=collapse_ws(expression),
                )
            )
    return casts


def find_checked_casts(expression: str, absolute_offset: int, starts: list[int]) -> list[CheckedCast]:
    casts: list[CheckedCast] = []
    for match in CHECKED_CAST_HEAD.finditer(expression):
        open_paren = match.end() - 1
        close_paren = find_matching(expression, open_paren)
        sign = "uint" if match.group("sign") == "Uint" else "int"
        casts.append(
            CheckedCast(
                line=line_for_offset(starts, absolute_offset + match.start()),
                target_type=f"{sign}{match.group('bits')}",
                expression=collapse_ws(expression[open_paren + 1 : close_paren]),
            )
        )
    return casts


def declaration_in(statement: str) -> Optional[tuple[str, TypeRef]]:
    match = DECL_ANY.search(statement)
    if not match:
        return None
    type_ref = parse_type_ref(match.group("decl_type"))
    name = match.group("name")
    if type_ref and name not in DATA_LOCATIONS and name not in TYPE_QUALIFIERS:
        return name, type_ref
    return None


def assignment_in(statement: str) -> Optional[tuple[str, str]]:
    decl = DECL_ASSIGN.search(statement)
    if decl:
        return decl.group("name"), decl.group("rhs")
    assign = ASSIGN_ANY.search(statement)
    if assign:
        return assign.group("name"), assign.group("rhs")
    return None


def valuation_terms(text: str) -> list[str]:
    found = []
    for name, pattern in VALUATION_PATTERNS.items():
        if re.search(pattern, text, re.I):
            found.append(name)
    return found


def make_finding(path: Path, func: FunctionRegion, raw: RawCast, checked: CheckedCast, terms: list[str]) -> dict:
    return {
        "rule_id": RULE_ID,
        "severity": "HIGH",
        "path": str(path),
        "function": func.name,
        "raw_cast": {
            "line": raw.line,
            "target_type": raw.target_type,
            "assigned_to": raw.assigned_to,
            "operand": raw.operand,
            "statement": raw.statement,
        },
        "checked_cast": {
            "line": checked.line,
            "target_type": checked.target_type,
            "expression": checked.expression,
        },
        "context_terms": terms,
        "message": (
            "unchecked narrowing cast taints an operand that feeds a checked SafeCast result "
            "inside a valuation-related expression"
        ),
    }


def analyze_function(
    path: Path,
    original: str,
    code: str,
    starts: list[int],
    func: FunctionRegion,
    structs: dict[str, dict[str, TypeRef]],
) -> list[dict]:
    function_text = original[func.start : func.end]
    terms = valuation_terms(function_text)
    if not terms:
        return []

    env = parse_params(func.params)
    tainted: dict[str, Taint] = {}
    findings: list[dict] = []
    seen_pairs: set[tuple[int, int, str]] = set()

    for statement in iter_statements(code, func.body_start, func.end - 1):
        declared = declaration_in(statement.text)
        if declared:
            env[declared[0]] = declared[1]

        checked_casts = find_checked_casts(statement.text, statement.start, starts)
        for checked in checked_casts:
            for name, taint in list(tainted.items()):
                if not _has_checked_unchecked_copresence(checked.expression, name):
                    continue
                if not (taint.arithmetic_seen or expression_has_arithmetic(checked.expression)):
                    continue
                key = (taint.origin.line, checked.line, name)
                if key in seen_pairs:
                    continue
                seen_pairs.add(key)
                findings.append(make_finding(path, func, taint.origin, checked, terms))

            inline_raw_casts = find_raw_casts(statement.text, statement.start, None, starts, env, structs)
            if inline_raw_casts and expression_has_arithmetic(checked.expression):
                for raw in inline_raw_casts:
                    key = (raw.line, checked.line, raw.operand)
                    if key not in seen_pairs:
                        seen_pairs.add(key)
                        findings.append(make_finding(path, func, raw, checked, terms))

        assignment = assignment_in(statement.text)
        if not assignment:
            continue
        target_name, rhs = assignment
        rhs_offset = statement.start + statement.text.find(rhs)
        raw_casts = find_raw_casts(rhs, rhs_offset, target_name, starts, env, structs)

        propagated: Optional[Taint] = None
        for name, taint in tainted.items():
            if _has_checked_unchecked_copresence(rhs, name):
                propagated = Taint(taint.origin, taint.arithmetic_seen or expression_has_arithmetic(rhs))
                break

        if raw_casts:
            tainted[target_name] = Taint(raw_casts[0], False)
        elif propagated:
            tainted[target_name] = propagated
        elif target_name in tainted:
            del tainted[target_name]

    return findings


def scan_solidity_file(path: Path) -> tuple[list[dict], Optional[str]]:
    original = path.read_text(encoding="utf-8", errors="replace")
    starts = line_starts_for(original)
    code = strip_comments_and_strings(original)
    balance_error = validate_balanced_units(code, starts)
    if balance_error:
        return [], balance_error
    structs = parse_structs(code)
    functions = parse_functions(code)
    findings: list[dict] = []
    for func in functions:
        findings.extend(analyze_function(path, original, code, starts, func, structs))
    return findings, None


def is_excluded_path(path: Path) -> bool:
    return any(part.lower() in PATH_PARTS_FOR_EXCLUSION for part in path.parts)


def gather_solidity_files(inputs: Iterable[str]) -> tuple[list[Path], list[Path]]:
    files: list[Path] = []
    excluded: list[Path] = []
    seen: set[str] = set()
    for raw in inputs:
        path = Path(raw)
        if path.is_dir():
            candidates = sorted(path.rglob("*.sol"))
        elif path.is_file() and path.suffix == ".sol":
            candidates = [path]
        else:
            candidates = []
        for candidate in candidates:
            key = str(candidate.resolve())
            if key in seen:
                continue
            seen.add(key)
            if is_excluded_path(candidate):
                excluded.append(candidate)
            else:
                files.append(candidate)
    return files, excluded


def scan_inputs(inputs: Iterable[str]) -> dict:
    files, excluded = gather_solidity_files(inputs)
    findings: list[dict] = []
    unparseable: list[dict] = []
    for path in files:
        try:
            file_findings, parse_error = scan_solidity_file(path)
        except OSError as exc:
            file_findings, parse_error = [], str(exc)
        if parse_error:
            unparseable.append({"path": str(path), "reason": parse_error})
            continue
        findings.extend(file_findings)

    if not files:
        scan_status = NO_SOLIDITY_FILES_FOUND
        status = "error"
    elif findings:
        scan_status = UNPARSEABLE if unparseable else OK
        status = "review"
    elif unparseable:
        scan_status = UNPARSEABLE
        status = "error"
    else:
        scan_status = OK
        status = "pass"

    return {
        "schema": SCHEMA,
        "status": status,
        "scan_status": scan_status,
        "summary": {
            "scanned_files": len(files),
            "excluded_files": len(excluded),
            "unparseable_files": len(unparseable),
            "findings": len(findings),
            "high_or_critical_findings": sum(1 for f in findings if f["severity"] in {"HIGH", "CRITICAL"}),
        },
        "excluded": [{"path": str(path), "reason": "structural_path_segment"} for path in excluded],
        "unparseable": unparseable,
        "findings": findings,
        "errors": [entry["reason"] for entry in unparseable]
        + (["no Solidity files found"] if not files else []),
    }


def format_human(result: dict) -> str:
    summary = result["summary"]
    lines = [
        f"schema: {result['schema']}",
        f"status: {result['status']}",
        (
            "summary: "
            f"scanned_files={summary['scanned_files']} "
            f"excluded_files={summary['excluded_files']} "
            f"unparseable_files={summary['unparseable_files']} "
            f"findings={summary['findings']} "
            f"high_or_critical_findings={summary['high_or_critical_findings']}"
        ),
    ]
    for entry in result["excluded"]:
        lines.append(f"excluded: {entry['path']} ({entry['reason']})")
    for entry in result["unparseable"]:
        lines.append(f"unparseable: {entry['path']} ({entry['reason']})")
    for finding in result["findings"]:
        raw = finding["raw_cast"]
        checked = finding["checked_cast"]
        lines.extend(
            [
                (
                    f"[{finding['severity']}] {finding['rule_id']} "
                    f"{finding['path']}:{checked['line']} in {finding['function']}"
                ),
                (
                    f"  raw cast: line {raw['line']} {raw['target_type']} "
                    f"<- {raw['operand']} assigned_to={raw['assigned_to']}"
                ),
                f"  checked cast: line {checked['line']} {checked['target_type']} <- {checked['expression']}",
                f"  context: {', '.join(finding['context_terms'])}",
                f"  reason: {finding['message']}",
            ]
        )
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect checked/unchecked cast asymmetry in Solidity valuation flows.")
    parser.add_argument("paths", nargs="+", help="Solidity files or directories to scan")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--human", action="store_true", help="emit human-readable output")
    mode.add_argument("--json", action="store_true", help="emit JSON output")
    parser.add_argument("--enforce", action="store_true", help="exit 1 when a HIGH or CRITICAL finding is present")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    result = scan_inputs(args.paths)
    if args.human:
        print(format_human(result))
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    if args.enforce and result["summary"]["high_or_critical_findings"] > 0:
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
