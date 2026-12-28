#!/usr/bin/env python3
"""Detect self-referential slippage/minimum-output bounds in Solidity."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


RULE_ID = "SELF_REFERENTIAL_SLIPPAGE_BOUND"

STATUS_HIGH = "HIGH_FINDINGS"
STATUS_CLEAN = "CLEAN_NO_FINDINGS"
STATUS_NO_FILES = "NO_FILES_FOUND"
STATUS_NO_CANDIDATES = "NO_CANDIDATES_FOUND"

IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
CALL_RE = re.compile(r"\b((?:[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)*[A-Za-z_][A-Za-z0-9_]*)\s*\(")

SOLIDITY_KEYWORDS = {
    "address",
    "after",
    "anonymous",
    "as",
    "assembly",
    "bool",
    "break",
    "bytes",
    "calldata",
    "constant",
    "constructor",
    "continue",
    "contract",
    "delete",
    "do",
    "else",
    "emit",
    "enum",
    "error",
    "event",
    "external",
    "false",
    "fixed",
    "for",
    "function",
    "if",
    "immutable",
    "import",
    "indexed",
    "interface",
    "internal",
    "is",
    "library",
    "mapping",
    "memory",
    "modifier",
    "new",
    "override",
    "payable",
    "pragma",
    "private",
    "public",
    "pure",
    "return",
    "returns",
    "storage",
    "struct",
    "this",
    "true",
    "try",
    "type",
    "ufixed",
    "unchecked",
    "using",
    "view",
    "virtual",
    "while",
}

TYPE_NAMES = {
    "address",
    "bool",
    "bytes",
    "bytes1",
    "bytes2",
    "bytes3",
    "bytes4",
    "bytes5",
    "bytes6",
    "bytes7",
    "bytes8",
    "bytes9",
    "bytes10",
    "bytes11",
    "bytes12",
    "bytes13",
    "bytes14",
    "bytes15",
    "bytes16",
    "bytes17",
    "bytes18",
    "bytes19",
    "bytes20",
    "bytes21",
    "bytes22",
    "bytes23",
    "bytes24",
    "bytes25",
    "bytes26",
    "bytes27",
    "bytes28",
    "bytes29",
    "bytes30",
    "bytes31",
    "bytes32",
    "int",
    "int8",
    "int16",
    "int24",
    "int32",
    "int40",
    "int48",
    "int56",
    "int64",
    "int72",
    "int80",
    "int88",
    "int96",
    "int104",
    "int112",
    "int120",
    "int128",
    "int136",
    "int144",
    "int152",
    "int160",
    "int168",
    "int176",
    "int184",
    "int192",
    "int200",
    "int208",
    "int216",
    "int224",
    "int232",
    "int240",
    "int248",
    "int256",
    "uint",
    "uint8",
    "uint16",
    "uint24",
    "uint32",
    "uint40",
    "uint48",
    "uint56",
    "uint64",
    "uint72",
    "uint80",
    "uint88",
    "uint96",
    "uint104",
    "uint112",
    "uint120",
    "uint128",
    "uint136",
    "uint144",
    "uint152",
    "uint160",
    "uint168",
    "uint176",
    "uint184",
    "uint192",
    "uint200",
    "uint208",
    "uint216",
    "uint224",
    "uint232",
    "uint240",
    "uint248",
    "uint256",
}

CONTROL_CALLEES = {"assert", "require", "revert", "if", "for", "while", "return", "emit"}


@dataclass
class VarInfo:
    sources: set[str]
    arithmetic: bool
    tolerance: bool
    expr: str
    line: int


@dataclass
class Candidate:
    name: str
    expr: str
    sources: set[str]
    arithmetic: bool
    tolerance: bool
    line: int
    function: str


@dataclass
class FunctionBlock:
    name: str
    body: str
    body_offset: int
    line: int


def strip_comments_and_strings(text: str) -> str:
    out: list[str] = []
    i = 0
    mode = "code"
    quote = ""
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if mode == "code":
            if ch == "/" and nxt == "/":
                out.extend((" ", " "))
                i += 2
                mode = "line_comment"
                continue
            if ch == "/" and nxt == "*":
                out.extend((" ", " "))
                i += 2
                mode = "block_comment"
                continue
            if ch in ("'", '"'):
                quote = ch
                out.append(" ")
                i += 1
                mode = "string"
                continue
            out.append(ch)
            i += 1
            continue
        if mode == "line_comment":
            if ch == "\n":
                out.append("\n")
                mode = "code"
            else:
                out.append(" ")
            i += 1
            continue
        if mode == "block_comment":
            if ch == "*" and nxt == "/":
                out.extend((" ", " "))
                i += 2
                mode = "code"
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if mode == "string":
            if ch == "\\" and i + 1 < len(text):
                out.extend(("\n" if ch == "\n" else " ", "\n" if nxt == "\n" else " "))
                i += 2
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            if ch == quote:
                mode = "code"
    return "".join(out)


def line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def find_matching(text: str, open_index: int, open_char: str, close_char: str) -> int:
    depth = 0
    for i in range(open_index, len(text)):
        if text[i] == open_char:
            depth += 1
        elif text[i] == close_char:
            depth -= 1
            if depth == 0:
                return i
    return -1


def iter_functions(cleaned: str) -> Iterable[FunctionBlock]:
    for match in re.finditer(r"\bfunction\s*([A-Za-z_][A-Za-z0-9_]*)?", cleaned):
        start = match.start()
        name = match.group(1) or "<fallback>"
        brace = cleaned.find("{", match.end())
        semi = cleaned.find(";", match.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        end = find_matching(cleaned, brace, "{", "}")
        if end == -1:
            continue
        yield FunctionBlock(
            name=name,
            body=cleaned[brace + 1 : end],
            body_offset=brace + 1,
            line=line_for_offset(cleaned, start),
        )


def split_statements(body: str, body_offset: int) -> list[tuple[str, int]]:
    statements: list[tuple[str, int]] = []
    start = 0
    paren = 0
    bracket = 0
    for i, ch in enumerate(body):
        if ch == "(":
            paren += 1
        elif ch == ")" and paren:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket:
            bracket -= 1
        elif ch == ";" and paren == 0 and bracket == 0:
            stmt = body[start:i].strip()
            if stmt:
                leading = len(body[start:i]) - len(body[start:i].lstrip())
                statements.append((stmt, body_offset + start + leading))
            start = i + 1
    tail = body[start:].strip()
    if tail:
        leading = len(body[start:]) - len(body[start:].lstrip())
        statements.append((tail, body_offset + start + leading))
    return statements


def simple_name(name: str) -> str:
    return name.replace(" ", "").split(".")[-1]


def normalize_expr(expr: str) -> str:
    compact = re.sub(r"\s+", "", expr)
    return compact[:180]


def is_type_or_control(callee: str) -> bool:
    simple = simple_name(callee)
    lower = simple.lower()
    return simple in TYPE_NAMES or lower in CONTROL_CALLEES or lower in SOLIDITY_KEYWORDS or simple[:1].isupper()


def call_sources(expr: str) -> set[str]:
    sources: set[str] = set()
    for match in CALL_RE.finditer(expr):
        callee = match.group(1).replace(" ", "")
        if is_type_or_control(callee):
            continue
        open_index = match.end() - 1
        close_index = find_matching(expr, open_index, "(", ")")
        if close_index == -1:
            args = ""
        else:
            args = expr[open_index + 1 : close_index]
        sources.add(f"{callee}({normalize_expr(args)})")
    return sources


def identifiers(expr: str) -> set[str]:
    return {item for item in IDENT_RE.findall(expr) if item not in SOLIDITY_KEYWORDS and item not in TYPE_NAMES}


def expr_sources(expr: str, vars_by_name: dict[str, VarInfo]) -> set[str]:
    sources = set(call_sources(expr))
    compact = expr.replace(" ", "")
    for name, info in vars_by_name.items():
        if "." in name and re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", compact):
            sources.update(info.sources)
    for ident in identifiers(expr):
        if ident in vars_by_name:
            sources.update(vars_by_name[ident].sources)
    return sources


def expr_traits(expr: str, vars_by_name: dict[str, VarInfo]) -> tuple[set[str], bool, bool]:
    sources = expr_sources(expr, vars_by_name)
    inherited_arithmetic = False
    inherited_tolerance = False
    for ident in identifiers(expr):
        info = vars_by_name.get(ident)
        if info is not None:
            inherited_arithmetic = inherited_arithmetic or info.arithmetic
            inherited_tolerance = inherited_tolerance or info.tolerance

    arithmetic = inherited_arithmetic or bool(re.search(r"[*%/+~-]", expr))
    lower = expr.lower()
    compact = re.sub(r"[\s_]", "", expr.lower())
    denominator = bool(re.search(r"/(?:100|10000|1e4)\b", compact)) or "bps" in lower or "basis" in lower
    slippage_word = "slippage" in lower or "tolerance" in lower
    near_percent = bool(re.search(r"\b(?:9[0-9]|[1-9][0-9]{2,3})\b", compact))
    tolerance = inherited_tolerance or (arithmetic and (denominator or slippage_word or near_percent))
    return sources, arithmetic, tolerance


def is_bound_name(name: str) -> bool:
    item = simple_name(name).lower()
    if not item or item in {"amount", "amountin", "amountout"}:
        return False
    if item in {"deadline", "recipient", "receiver", "owner"}:
        return False
    if "admin" in item:
        return False
    return (
        item.startswith("min")
        or item.endswith("min")
        or "minimum" in item
        or "minout" in item
        or "minamount" in item
        or "minshare" in item
        or re.search(r"amount[0-9a-z]*min", item) is not None
        or item.startswith("max")
        or item.endswith("max")
        or "maximum" in item
        or "amountinmax" in item
        or "slippage" in item
        or "tolerance" in item
    )


def is_trade_amount_name(name: str) -> bool:
    item = simple_name(name).lower()
    if is_bound_name(item):
        return False
    if item in {"deadline", "recipient", "receiver", "owner", "to", "from"}:
        return False
    return (
        "desired" in item
        or "required" in item
        or "expected" in item
        or "amountspecified" in item
        or item in {"amountin", "amountout", "assets", "shares", "liquidity"}
        or item.endswith("shares")
        or item.endswith("liquidity")
    )


def is_trade_call(callee: str) -> bool:
    item = simple_name(callee).lower()
    return any(
        word in item
        for word in (
            "swap",
            "mint",
            "liquidity",
            "deposit",
            "redeem",
            "withdraw",
            "convert",
            "trade",
            "buy",
            "sell",
        )
    ) or item in {"exactinput", "exactinputsingle", "exactoutput", "exactoutputsingle"}


def find_assignment_symbol(stmt: str) -> int:
    paren = 0
    bracket = 0
    brace = 0
    for i, ch in enumerate(stmt):
        if ch == "(":
            paren += 1
        elif ch == ")" and paren:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket:
            bracket -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}" and brace:
            brace -= 1
        elif ch == "=" and paren == 0 and bracket == 0 and brace == 0:
            prev = stmt[i - 1] if i > 0 else ""
            nxt = stmt[i + 1] if i + 1 < len(stmt) else ""
            if prev not in {"!", "=", "<", ">", ":"} and nxt not in {"=", ">"}:
                return i
    return -1


def extract_lhs_names(lhs: str) -> list[str]:
    lhs = lhs.strip()
    if not lhs:
        return []
    if lhs.startswith("(") and ")" in lhs:
        inside = lhs[1 : lhs.rfind(")")]
        names = []
        for part in inside.split(","):
            tokens = [tok for tok in IDENT_RE.findall(part) if tok not in SOLIDITY_KEYWORDS and tok not in TYPE_NAMES]
            if tokens:
                names.append(tokens[-1])
        return names
    match = re.search(r"([A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*(?:\[[^\]]*\]\s*)*$", lhs)
    if not match:
        return []
    return [match.group(1).replace(" ", "")]


def register_var(vars_by_name: dict[str, VarInfo], name: str, info: VarInfo) -> None:
    vars_by_name[name] = info
    simple = simple_name(name)
    if simple:
        vars_by_name[simple] = info


def split_top_level_csv(text: str) -> list[str]:
    parts: list[str] = []
    start = 0
    paren = bracket = brace = 0
    for i, ch in enumerate(text):
        if ch == "(":
            paren += 1
        elif ch == ")" and paren:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket:
            bracket -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}" and brace:
            brace -= 1
        elif ch == "," and paren == 0 and bracket == 0 and brace == 0:
            part = text[start:i].strip()
            if part:
                parts.append(part)
            start = i + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def read_named_value(text: str, value_start: int) -> tuple[str, int]:
    paren = bracket = brace = 0
    i = value_start
    while i < len(text):
        ch = text[i]
        if ch == "(":
            paren += 1
        elif ch == ")" and paren:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket:
            bracket -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}":
            if brace == 0 and paren == 0 and bracket == 0:
                break
            if brace:
                brace -= 1
        elif ch == "," and paren == 0 and bracket == 0 and brace == 0:
            break
        i += 1
    return text[value_start:i].strip(), i


def named_pairs(stmt: str) -> list[tuple[str, str, int]]:
    pairs: list[tuple[str, str, int]] = []
    pos = 0
    while pos < len(stmt):
        match = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:", stmt[pos:])
        if not match:
            break
        label_start = pos + match.start(1)
        colon = pos + match.end()
        label = match.group(1)
        value, end = read_named_value(stmt, colon)
        if value:
            pairs.append((label, value, label_start))
        pos = max(end + 1, colon + 1)
    return pairs


def calls_with_args(stmt: str) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []
    for match in CALL_RE.finditer(stmt):
        callee = match.group(1).replace(" ", "")
        if is_type_or_control(callee):
            continue
        open_index = match.end() - 1
        close_index = find_matching(stmt, open_index, "(", ")")
        if close_index == -1:
            continue
        calls.append((callee, stmt[open_index + 1 : close_index]))
    return calls


def expression_looks_like_bound(expr: str) -> bool:
    ids = identifiers(expr)
    return any(is_bound_name(ident) for ident in ids)


def scan_function(cleaned: str, function: FunctionBlock) -> tuple[list[dict[str, object]], int]:
    vars_by_name: dict[str, VarInfo] = {}
    candidates: list[Candidate] = []
    trade_sources: set[str] = set()
    statements = split_statements(function.body, function.body_offset)

    for stmt, stmt_offset in statements:
        assign = find_assignment_symbol(stmt)
        if assign != -1:
            lhs = stmt[:assign]
            rhs = stmt[assign + 1 :]
            sources, arithmetic, tolerance = expr_traits(rhs, vars_by_name)
            line = line_for_offset(cleaned, stmt_offset + assign + 1)
            for name in extract_lhs_names(lhs):
                info = VarInfo(sources=sources, arithmetic=arithmetic, tolerance=tolerance, expr=rhs.strip(), line=line)
                register_var(vars_by_name, name, info)
                if is_bound_name(name):
                    candidates.append(
                        Candidate(
                            name=simple_name(name),
                            expr=rhs.strip(),
                            sources=set(sources),
                            arithmetic=arithmetic,
                            tolerance=tolerance,
                            line=line,
                            function=function.name,
                        )
                    )
                elif is_trade_amount_name(name) and sources:
                    trade_sources.update(sources)

        for label, value, rel_label_start in named_pairs(stmt):
            sources, arithmetic, tolerance = expr_traits(value, vars_by_name)
            line = line_for_offset(cleaned, stmt_offset + rel_label_start)
            if is_bound_name(label):
                candidates.append(
                    Candidate(
                        name=label,
                        expr=value,
                        sources=set(sources),
                        arithmetic=arithmetic,
                        tolerance=tolerance,
                        line=line,
                        function=function.name,
                    )
                )
            elif is_trade_amount_name(label) and sources:
                trade_sources.update(sources)

        for callee, args in calls_with_args(stmt):
            if not is_trade_call(callee):
                continue
            if ":" in args:
                continue
            for arg in split_top_level_csv(args):
                if expression_looks_like_bound(arg):
                    continue
                sources = expr_sources(arg, vars_by_name)
                if sources:
                    trade_sources.update(sources)

    findings: list[dict[str, object]] = []
    seen: set[tuple[object, ...]] = set()
    for candidate in candidates:
        shared = sorted(candidate.sources & trade_sources)
        if not shared:
            continue
        if not (candidate.tolerance or candidate.arithmetic):
            continue
        key = (candidate.function, candidate.line, candidate.name, tuple(shared))
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            {
                "rule_id": RULE_ID,
                "severity": "HIGH",
                "function": candidate.function,
                "line": candidate.line,
                "bound": candidate.name,
                "expression": " ".join(candidate.expr.split()),
                "shared_sources": shared,
                "message": (
                    f"{candidate.name} is derived from the same local quote/price source "
                    "used to size a trade amount in this function"
                ),
            }
        )
    return findings, len(candidates)


def scan_file(path: Path) -> tuple[list[dict[str, object]], int, int]:
    text = path.read_text(encoding="utf-8", errors="replace")
    cleaned = strip_comments_and_strings(text)
    findings: list[dict[str, object]] = []
    candidate_count = 0
    function_count = 0
    for function in iter_functions(cleaned):
        function_count += 1
        function_findings, function_candidates = scan_function(cleaned, function)
        candidate_count += function_candidates
        for finding in function_findings:
            item = dict(finding)
            item["file"] = str(path)
            findings.append(item)
    return findings, candidate_count, function_count


def collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path] if path.suffix == ".sol" else []
    if path.is_dir():
        return sorted(item for item in path.rglob("*.sol") if item.is_file())
    return []


def scan_path(path: str | Path) -> dict[str, object]:
    root = Path(path)
    files = collect_files(root)
    findings: list[dict[str, object]] = []
    candidate_count = 0
    function_count = 0
    for file_path in files:
        file_findings, file_candidates, file_functions = scan_file(file_path)
        findings.extend(file_findings)
        candidate_count += file_candidates
        function_count += file_functions

    high_count = sum(1 for finding in findings if finding.get("severity") == "HIGH")
    if not files:
        statuses = [STATUS_NO_FILES]
    elif candidate_count == 0:
        statuses = [STATUS_NO_CANDIDATES]
    elif high_count:
        statuses = [STATUS_HIGH]
    else:
        statuses = [STATUS_CLEAN]

    return {
        "schema": "openwatch.findings.v1",
        "tool": "self-referential-slippage-bound-audit",
        "rule_id": RULE_ID,
        "status": statuses[0],
        "statuses": statuses,
        "summary": {
            "file_count": len(files),
            "function_count": function_count,
            "candidate_count": candidate_count,
            "finding_count": len(findings),
            "high_count": high_count,
        },
        "findings": findings,
    }


def render_human(result: dict[str, object]) -> str:
    summary = result["summary"]
    assert isinstance(summary, dict)
    lines = [
        f"statuses: {', '.join(result['statuses'])}",
        (
            "summary: "
            f"files={summary['file_count']} "
            f"functions={summary['function_count']} "
            f"candidates={summary['candidate_count']} "
            f"findings={summary['finding_count']} "
            f"high={summary['high_count']}"
        ),
    ]
    findings = result["findings"]
    assert isinstance(findings, list)
    for finding in findings:
        assert isinstance(finding, dict)
        lines.append(
            f"HIGH {finding['file']}:{finding['line']} "
            f"{finding['function']}() {finding['bound']} - {finding['message']}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detect self-referential Solidity slippage bounds.")
    parser.add_argument("path", help="Solidity file or directory to scan")
    parser.add_argument("--human", action="store_true", help="emit a concise human-readable report")
    parser.add_argument("--enforce", action="store_true", help="exit 1 when HIGH findings are present")
    args = parser.parse_args(argv)

    result = scan_path(args.path)
    if args.human:
        print(render_human(result))
    else:
        print(json.dumps(result, indent=2, sort_keys=True))

    high_count = result["summary"]["high_count"]
    assert isinstance(high_count, int)
    if args.enforce and high_count:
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
