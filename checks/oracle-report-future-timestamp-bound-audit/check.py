#!/usr/bin/env python3
"""Offline Solidity detector for future-dated oracle report acceptance."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


DETECTOR = "oracle-report-future-timestamp-bound-audit"
SCHEMA = "openwatch.findings.v1"
VULN_CLASS = "oracle-report-future-timestamp-bound"

TIME_FIELD_NAMES = {
    "timestamp",
    "publishTime",
    "observationTime",
    "validAfter",
    "reportTime",
}
TIME_FIELD_RE = re.compile(
    r"^(?:timestamp|publishTime|observationTime|validAfter|reportTime)$"
)
PRICE_FIELD_RE = re.compile(
    r"(?:^|_)(?:price|markPrice|indexPrice|oraclePrice|answer|rate|value|quote|mid|bid|ask|px|nav|mark|spot)(?:_|$)|"
    r"(?:Price|Rate|Value|Quote|Answer|Bid|Ask|NAV|Nav|Px)$",
    re.I,
)
ECONOMIC_CONTEXT_RE = re.compile(
    r"(?:price|oracle|settle|settlement|pnl|profit|loss|liquidat|collateral|margin|"
    r"position|perp|leverage|notional|mark|trade|fill|execute|swap|borrow|repay|"
    r"valuation|value|quote|index|funding|payoff|payout)",
    re.I,
)
LEVERAGED_CONTEXT_RE = re.compile(
    r"(?:pnl|profit|loss|settle|settlement|liquidat|margin|position|perp|leverage|"
    r"notional|funding|close|open|realized)",
    re.I,
)
LAST_TIME_RE = re.compile(
    r"\b(?:last|latest|previous|prev)[A-Za-z0-9_]*(?:time|timestamp|ts|at|report|publish|observ)[A-Za-z0-9_]*\s*\[[^\]]+\]"
    r"|\blastTs\s*\[[^\]]+\]"
    r"|\blastSeen\s*\[[^\]]+\]",
    re.I,
)
COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.M,
)
IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
STRUCT_RE = re.compile(r"\bstruct\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\{", re.M)
FUNCTION_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
ASSIGNMENT_RE = re.compile(
    r"(?P<lhs>\b[A-Za-z_][A-Za-z0-9_]*\b)\s*=\s*(?P<rhs>[^;{}]+);",
    re.S,
)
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
SKIP_LHS = {
    "if",
    "for",
    "while",
    "return",
    "require",
    "assert",
    "revert",
    "emit",
    "delete",
    "new",
}


@dataclass(frozen=True)
class StructDef:
    name: str
    fields: dict[str, str]


@dataclass(frozen=True)
class Param:
    type_name: str
    name: str


@dataclass(frozen=True)
class FunctionBlock:
    name: str
    params: tuple[Param, ...]
    line: int
    body: str
    source: str


@dataclass(frozen=True)
class Condition:
    kind: str
    text: str
    after: str


@dataclass
class TimeCandidate:
    canonical: str
    field: str
    base: str | None
    aliases: set[str]


def blank_preserving_newlines(match: re.Match[str]) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def strip_comments_and_strings(text: str) -> str:
    return COMMENT_OR_STRING_RE.sub(blank_preserving_newlines, text)


def compact(text: str, limit: int = 300) -> str:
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


def split_top_level(text: str, delimiter: str = ",") -> list[str]:
    parts: list[str] = []
    start = 0
    paren = bracket = angle = 0
    for index, char in enumerate(text):
        if char == "(":
            paren += 1
        elif char == ")":
            paren = max(0, paren - 1)
        elif char == "[":
            bracket += 1
        elif char == "]":
            bracket = max(0, bracket - 1)
        elif char == "<":
            angle += 1
        elif char == ">":
            angle = max(0, angle - 1)
        elif char == delimiter and paren == 0 and bracket == 0 and angle == 0:
            parts.append(text[start:index].strip())
            start = index + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def parse_params(params_src: str) -> tuple[Param, ...]:
    params: list[Param] = []
    for raw in split_top_level(params_src):
        cleaned = re.sub(r"\s+", " ", raw.replace("\n", " ")).strip()
        if not cleaned:
            continue
        tokens = IDENT_RE.findall(cleaned)
        if not tokens:
            continue
        if len(tokens) == 1:
            type_name = tokens[0]
            name = tokens[0]
        else:
            name = tokens[-1]
            type_name = tokens[0]
        if name in {"memory", "storage", "calldata", "payable"} and len(tokens) >= 2:
            name = tokens[-2]
        params.append(Param(type_name=type_name, name=name))
    return tuple(params)


def parse_structs(code: str) -> dict[str, StructDef]:
    structs: dict[str, StructDef] = {}
    for match in STRUCT_RE.finditer(code):
        open_brace = match.end() - 1
        close_brace = find_matching_pair(code, open_brace, "{", "}")
        if close_brace == -1:
            continue
        body = code[open_brace + 1 : close_brace]
        fields: dict[str, str] = {}
        for declaration in body.split(";"):
            tokens = IDENT_RE.findall(declaration)
            if len(tokens) < 2:
                continue
            field_name = tokens[-1]
            type_name = tokens[0]
            fields[field_name] = type_name
        structs[match.group("name")] = StructDef(name=match.group("name"), fields=fields)
    return structs


def parse_functions(code: str) -> list[FunctionBlock]:
    functions: list[FunctionBlock] = []
    for match in FUNCTION_RE.finditer(code):
        param_open = match.end() - 1
        param_close = find_matching_pair(code, param_open, "(", ")")
        if param_close == -1:
            continue
        brace = code.find("{", param_close)
        semicolon = code.find(";", param_close)
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue
        close_brace = find_matching_pair(code, brace, "{", "}")
        if close_brace == -1:
            continue
        params_src = code[param_open + 1 : param_close]
        functions.append(
            FunctionBlock(
                name=match.group("name"),
                params=parse_params(params_src),
                line=line_for(code, match.start()),
                body=code[brace + 1 : close_brace],
                source=code[match.start() : close_brace + 1],
            )
        )
    return functions


def expr_pattern(expr: str) -> str:
    if "." in expr:
        base, field = expr.split(".", 1)
        return rf"\b{re.escape(base)}\s*\.\s*{re.escape(field)}\b"
    return rf"\b{re.escape(expr)}\b"


def contains_expr(text: str, expr: str) -> bool:
    return re.search(expr_pattern(expr), text) is not None


def expression_alternation(expressions: set[str]) -> str:
    patterns = [expr_pattern(expr) for expr in sorted(expressions, key=len, reverse=True)]
    return "(?:" + "|".join(patterns) + ")"


def add_aliases_from_assignments(body: str, expressions: set[str]) -> set[str]:
    aliases = set(expressions)
    changed = True
    while changed:
        changed = False
        for match in ASSIGNMENT_RE.finditer(body):
            lhs = match.group("lhs")
            rhs = match.group("rhs")
            if lhs in aliases or lhs in SKIP_LHS:
                continue
            if any(contains_expr(rhs, expr) for expr in aliases):
                aliases.add(lhs)
                changed = True
    return aliases


def local_struct_bases(body: str, structs: dict[str, StructDef]) -> dict[str, str]:
    bases: dict[str, str] = {}
    for struct_name, struct_def in structs.items():
        if not any(TIME_FIELD_RE.match(field) for field in struct_def.fields):
            continue
        pattern = re.compile(
            rf"\b{re.escape(struct_name)}\s+(?:memory|calldata|storage)?\s*([A-Za-z_][A-Za-z0-9_]*)\b"
        )
        for match in pattern.finditer(body):
            bases[match.group(1)] = struct_name
    return bases


def discover_time_candidates(
    function: FunctionBlock, structs: dict[str, StructDef]
) -> list[TimeCandidate]:
    candidates: list[TimeCandidate] = []
    seen: set[str] = set()
    bases: dict[str, str] = {}
    for param in function.params:
        if param.type_name in structs:
            bases[param.name] = param.type_name
        if TIME_FIELD_RE.match(param.name):
            aliases = add_aliases_from_assignments(function.body, {param.name})
            candidates.append(
                TimeCandidate(
                    canonical=param.name,
                    field=param.name,
                    base=None,
                    aliases=aliases,
                )
            )
            seen.add(param.name)

    bases.update(local_struct_bases(function.body, structs))
    for base, struct_name in bases.items():
        struct_def = structs.get(struct_name)
        if not struct_def:
            continue
        for field in struct_def.fields:
            if not TIME_FIELD_RE.match(field):
                continue
            canonical = f"{base}.{field}"
            if canonical in seen:
                continue
            expressions = {canonical}
            aliases = add_aliases_from_assignments(function.body, expressions)
            candidates.append(
                TimeCandidate(
                    canonical=canonical,
                    field=field,
                    base=base,
                    aliases=aliases,
                )
            )
            seen.add(canonical)
    return candidates


def extract_call_conditions(body: str, keyword: str) -> list[Condition]:
    conditions: list[Condition] = []
    pattern = re.compile(rf"\b{keyword}\s*\(")
    for match in pattern.finditer(body):
        open_paren = body.find("(", match.start())
        close_paren = find_matching_pair(body, open_paren, "(", ")")
        if close_paren == -1:
            continue
        args = body[open_paren + 1 : close_paren]
        condition = split_top_level(args)[0] if split_top_level(args) else args
        conditions.append(
            Condition(
                kind=keyword,
                text=condition,
                after=body[close_paren + 1 : close_paren + 100],
            )
        )
    return conditions


def extract_conditions(body: str) -> list[Condition]:
    conditions: list[Condition] = []
    conditions.extend(extract_call_conditions(body, "require"))
    conditions.extend(extract_call_conditions(body, "assert"))
    if_pattern = re.compile(r"\bif\s*\(")
    for match in if_pattern.finditer(body):
        open_paren = body.find("(", match.start())
        close_paren = find_matching_pair(body, open_paren, "(", ")")
        if close_paren == -1:
            continue
        conditions.append(
            Condition(
                kind="if",
                text=body[open_paren + 1 : close_paren],
                after=body[close_paren + 1 : close_paren + 140],
            )
        )
    return conditions


def has_staleness_floor(candidate: TimeCandidate, conditions: list[Condition]) -> bool:
    time_alt = expression_alternation(candidate.aliases)
    block_time = r"(?:\bblock\s*\.\s*timestamp\b|\bnow\b)"
    floor_patterns = [
        re.compile(rf"{block_time}\s*-\s*(?:uint\d*\s*\(\s*)?{time_alt}\s*\)?\s*(?:<=|<)\s*[^&|,)]+", re.S),
        re.compile(rf"{time_alt}\s*\+\s*[^&|,)]+\s*(?:>=|>)\s*{block_time}", re.S),
        re.compile(rf"{block_time}\s*(?:<=|<)\s*{time_alt}\s*\+\s*[^&|,)]+", re.S),
    ]
    for condition in conditions:
        text = condition.text
        if any(pattern.search(text) for pattern in floor_patterns):
            return True
    return False


def has_upper_timestamp_bound(candidate: TimeCandidate, conditions: list[Condition]) -> bool:
    time_alt = expression_alternation(candidate.aliases)
    block_time = r"(?:\bblock\s*\.\s*timestamp\b|\bnow\b)"
    block_with_tolerance = rf"{block_time}(?:\s*\+\s*[^&|,)]+)?"
    require_patterns = [
        re.compile(rf"{time_alt}\s*(?:<=|<)\s*{block_with_tolerance}", re.S),
        re.compile(rf"{block_with_tolerance}\s*(?:>=|>)\s*{time_alt}", re.S),
    ]
    revert_patterns = [
        re.compile(rf"{time_alt}\s*(?:>|>=)\s*{block_with_tolerance}", re.S),
        re.compile(rf"{block_with_tolerance}\s*(?:<|<=)\s*{time_alt}", re.S),
    ]
    for condition in conditions:
        text = condition.text
        if condition.kind in {"require", "assert"}:
            if any(pattern.search(text) for pattern in require_patterns):
                return True
        elif condition.kind == "if" and re.search(r"\brevert\b", condition.after):
            if any(pattern.search(text) for pattern in revert_patterns):
                return True
    return False


def has_per_key_monotonic(candidate: TimeCandidate, function: FunctionBlock, conditions: list[Condition]) -> bool:
    time_alt = expression_alternation(candidate.aliases)
    last_ref = LAST_TIME_RE.pattern
    forward_patterns = [
        re.compile(rf"{time_alt}\s*(?:>|>=)\s*(?:{last_ref})", re.S | re.I),
        re.compile(rf"(?:{last_ref})\s*(?:<|<=)\s*{time_alt}", re.S | re.I),
    ]
    revert_patterns = [
        re.compile(rf"{time_alt}\s*(?:<=|<)\s*(?:{last_ref})", re.S | re.I),
        re.compile(rf"(?:{last_ref})\s*(?:>=|>)\s*{time_alt}", re.S | re.I),
    ]
    saw_check = False
    for condition in conditions:
        text = condition.text
        if condition.kind in {"require", "assert"} and any(pattern.search(text) for pattern in forward_patterns):
            saw_check = True
        if condition.kind == "if" and re.search(r"\brevert\b", condition.after):
            if any(pattern.search(text) for pattern in revert_patterns):
                saw_check = True
    if not saw_check:
        return False

    update_patterns = [
        re.compile(rf"(?:{last_ref})\s*=\s*(?:{time_alt})\s*;", re.S | re.I),
        re.compile(rf"(?:{last_ref})\s*=\s*(?:uint\d*\s*\(\s*)?(?:{time_alt})\s*\)?\s*;", re.S | re.I),
    ]
    return any(pattern.search(function.body) for pattern in update_patterns)


def price_expressions_for_base(body: str, base: str | None) -> set[str]:
    expressions: set[str] = set()
    if base:
        pattern = re.compile(rf"\b{re.escape(base)}\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\b")
        for match in pattern.finditer(body):
            field = match.group(1)
            if PRICE_FIELD_RE.search(field):
                expressions.add(f"{base}.{field}")
    for name in IDENT_RE.findall(body):
        if PRICE_FIELD_RE.search(name):
            expressions.add(name)
    return expressions


def price_reaches_economic_sink(function: FunctionBlock, candidate: TimeCandidate) -> bool:
    price_exprs = price_expressions_for_base(function.body, candidate.base)
    if not price_exprs:
        return False
    price_aliases = add_aliases_from_assignments(function.body, price_exprs)
    economic_text = f"{function.name}\n{function.body}"
    if not ECONOMIC_CONTEXT_RE.search(economic_text):
        return False

    statements = [stmt.strip() for stmt in re.split(r";|\n", function.body) if stmt.strip()]
    for statement in statements:
        if not any(contains_expr(statement, expr) for expr in price_aliases):
            continue
        if re.search(r"[*\/+\-]", statement) and ECONOMIC_CONTEXT_RE.search(statement + " " + function.name):
            return True
        if re.search(
            r"(?:pnl|profit|loss|settle|value|price|quote|collateral|margin|notional|position|liquidat|payout|amountOut)",
            statement,
            re.I,
        ):
            return True
        if re.search(r"\breturn\b", statement) and re.search(r"(?:price|value|quote|rate|answer)", function.name, re.I):
            return True
    return False


def missing_check_label(has_upper_bound: bool, has_monotonic: bool) -> str:
    if not has_upper_bound and not has_monotonic:
        return "an upper timestamp bound and a per-key monotonicity check"
    if not has_upper_bound:
        return "an upper timestamp bound"
    if not has_monotonic:
        return "a per-key monotonicity check"
    return ""


def severity_for(function: FunctionBlock) -> str:
    if LEVERAGED_CONTEXT_RE.search(f"{function.name}\n{function.body}"):
        return "HIGH"
    return "MEDIUM"


def exploit_sketch_for(function: FunctionBlock, candidate: TimeCandidate, has_floor: bool) -> str:
    prefix = "A future-dated accepted report"
    if has_floor:
        prefix = "A report that only satisfies the staleness floor"
    if LEVERAGED_CONTEXT_RE.search(f"{function.name}\n{function.body}"):
        return (
            f"{prefix} can be consumed by {function.name} before the market can arbitrate it, "
            "realizing instant PnL against open leveraged or settlement-sensitive positions."
        )
    return (
        f"{prefix} can be consumed by {function.name} as a current oracle value, "
        "letting a future price update affect pricing before its intended time."
    )


def analyze_source(path: Path, source: str) -> list[dict[str, Any]]:
    code = strip_comments_and_strings(source)
    structs = parse_structs(code)
    functions = parse_functions(code)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()

    for function in functions:
        conditions = extract_conditions(function.body)
        for candidate in discover_time_candidates(function, structs):
            if not price_reaches_economic_sink(function, candidate):
                continue
            has_floor = has_staleness_floor(candidate, conditions)
            has_upper_bound = has_upper_timestamp_bound(candidate, conditions)
            has_monotonic = has_per_key_monotonic(candidate, function, conditions)
            if has_upper_bound and has_monotonic:
                continue

            key = (function.name, function.line, candidate.canonical)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                {
                    "consumer_fn": function.name,
                    "time_field": candidate.canonical,
                    "has_floor": has_floor,
                    "has_upper_bound": has_upper_bound,
                    "has_monotonic": has_monotonic,
                    "missing_check": missing_check_label(has_upper_bound, has_monotonic),
                    "why": (
                        f"Function `{function.name}` consumes report time `{candidate.canonical}` "
                        f"without {missing_check_label(has_upper_bound, has_monotonic)}, so a "
                        "future-dated or out-of-order report can affect value-sensitive accounting."
                    ),
                    "exploit_sketch": exploit_sketch_for(function, candidate, has_floor),
                    "severity": severity_for(function),
                    "source_file": str(path),
                    "line": function.line,
                    "vuln_class": VULN_CLASS,
                    "evidence": {
                        "time_aliases": sorted(candidate.aliases),
                        "function_excerpt": compact(function.source),
                    },
                }
            )
    return findings


def iter_solidity_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root] if root.suffix == ".sol" else []
    if not root.is_dir():
        return []
    files: list[Path] = []
    for path in root.rglob("*.sol"):
        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue
        files.append(path)
    return sorted(files)


def build_output(findings: list[dict[str, Any]], inputs: list[str]) -> dict[str, Any]:
    errors = [] if inputs else ["no Solidity files found"]
    return {
        "schema": SCHEMA,
        "detector": DETECTOR,
        "status": "error" if errors else ("review-needed" if findings else "pass"),
        "inputs": inputs,
        "findings": findings,
        "errors": errors,
        "summary": {
            "finding_count": len(findings),
            "high_or_critical_count": sum(
                1 for finding in findings if finding.get("severity") in {"HIGH", "CRITICAL"}
            ),
        },
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Detect oracle report consumers missing future timestamp bounds or monotonic ordering."
    )
    parser.add_argument("paths", nargs="+", help="Solidity file or directory paths to scan.")
    parser.add_argument(
        "--report",
        help="Optional path for the JSON report.",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    report_path = Path(args.report).expanduser().resolve(strict=False) if args.report else None

    files: list[Path] = []
    for raw in args.paths:
        root = Path(raw).expanduser()
        files.extend(iter_solidity_files(root))
    files = sorted(dict.fromkeys(files))

    findings: list[dict[str, Any]] = []
    for path in files:
        try:
            source = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            source = path.read_text(encoding="latin-1")
        findings.extend(analyze_source(path, source))

    output = build_output(findings, [str(path) for path in files])
    rendered = json.dumps(output, indent=2, sort_keys=True)
    print(rendered)

    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(rendered + "\n", encoding="utf-8")

    if output["errors"]:
        return 2
    return 1 if output["summary"]["high_or_critical_count"] else 0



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
