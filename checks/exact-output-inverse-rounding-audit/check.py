#!/usr/bin/env python3
"""Detector for exact-output inverse rounding leads.

The scanner is intentionally stdlib-only and read-only with respect to scanned
Solidity sources. It uses lightweight Solidity structure recovery rather than a
full compiler front-end so it can run in an offline fixture environment.
"""

from __future__ import annotations

import argparse
import bisect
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
from typing import Iterable, Sequence


TOOL_NAME = "exact-output-inverse-rounding-detector"
RULE1_ID = "EXACT_OUTPUT_INVERSE_NO_INPUT_FLOOR"
RULE2_ID = "INVARIANT_FLOOR_CONSTANT_ADMIN_ONLY"

# Mutation-proof tests flip this value. When False, a
# require(amountIn != 0) guard is deliberately misclassified as a real floor.
NON_ZERO_GUARD_IS_NOT_FLOOR = True

FLOOR_CONSTANT_RE = re.compile(
    r"^(?:MIN_(?:BALANCE|RESERVE)(?:_[A-Z0-9]+)?|MINIMUM_[A-Z0-9_]+|[A-Z0-9_]+_FLOOR)$"
)
VISIBILITIES = ("external", "public", "internal", "private")
STATELESS_MUTABILITY = ("view", "pure")


@dataclass(frozen=True)
class Param:
    type_text: str
    name: str


@dataclass
class FunctionDef:
    name: str
    file: "SourceFile"
    start_index: int
    body_start_index: int
    body_end_index: int
    start_line: int
    end_line: int
    signature: str
    params: list[Param]
    visibility: str
    body_text: str

    @property
    def body_lines(self) -> list[tuple[int, str]]:
        return [
            (line_no, self.file.lines[line_no - 1])
            for line_no in range(self.start_line, self.end_line + 1)
            if 1 <= line_no <= len(self.file.lines)
        ]


@dataclass(frozen=True)
class ConstantDef:
    name: str
    file: "SourceFile"
    line: int
    evidence: str


@dataclass
class SourceFile:
    path: Path
    text: str
    sanitized: str
    lines: list[str]
    sanitized_lines: list[str]
    line_starts: list[int]
    functions: list[FunctionDef]
    constants: list[ConstantDef]
    errors: list[str]

    def line_for_index(self, index: int) -> int:
        return bisect.bisect_right(self.line_starts, index)

    def source_line(self, line_no: int) -> str:
        if 1 <= line_no <= len(self.lines):
            return self.lines[line_no - 1].strip()
        return ""


@dataclass(frozen=True)
class Assignment:
    lhs: str
    helper: str
    statement: str
    line: int


@dataclass(frozen=True)
class RequireStatement:
    statement: str
    line: int
    evidence: str


def strip_comments_preserve(source: str) -> str:
    """Remove Solidity comments while preserving offsets and line count."""

    out: list[str] = []
    i = 0
    n = len(source)
    state = "normal"
    quote = ""
    escaped = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if state == "normal":
            if ch in ("'", '"'):
                state = "string"
                quote = ch
                escaped = False
                out.append(ch)
                i += 1
            elif ch == "/" and nxt == "/":
                out.extend((" ", " "))
                i += 2
                while i < n and source[i] != "\n":
                    out.append(" ")
                    i += 1
            elif ch == "/" and nxt == "*":
                out.extend((" ", " "))
                i += 2
                state = "block_comment"
            else:
                out.append(ch)
                i += 1
        elif state == "block_comment":
            if ch == "*" and nxt == "/":
                out.extend((" ", " "))
                i += 2
                state = "normal"
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
        else:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                state = "normal"
            i += 1

    return "".join(out)


def build_line_starts(source: str) -> list[int]:
    starts = [0]
    for match in re.finditer(r"\n", source):
        starts.append(match.end())
    return starts


def find_matching(text: str, start: int, opener: str, closer: str) -> int:
    depth = 0
    i = start
    while i < len(text):
        ch = text[i]
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def parse_params(raw_params: str) -> list[Param]:
    params: list[Param] = []
    for raw in raw_params.split(","):
        part = " ".join(raw.replace("\n", " ").split())
        if not part:
            continue
        tokens = part.split()
        if not tokens:
            continue
        name = tokens[-1]
        if name in {"memory", "calldata", "storage", "payable"}:
            continue
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            continue
        params.append(Param(type_text=" ".join(tokens[:-1]), name=name))
    return params


def parse_functions(source: SourceFile) -> tuple[list[FunctionDef], list[str]]:
    functions: list[FunctionDef] = []
    errors: list[str] = []
    text = source.sanitized

    for match in re.finditer(r"\bfunction\b", text):
        start = match.start()
        cursor = match.end()
        name_match = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)?", text[cursor:])
        name = ""
        if name_match and name_match.group(1):
            name = name_match.group(1)
            cursor += name_match.end()
        open_paren = text.find("(", cursor)
        if open_paren == -1:
            errors.append(f"function at line {source.line_for_index(start)} has no parameter list")
            continue
        close_paren = find_matching(text, open_paren, "(", ")")
        if close_paren == -1:
            errors.append(f"function at line {source.line_for_index(start)} has unmatched parameters")
            continue

        next_brace = text.find("{", close_paren + 1)
        next_semicolon = text.find(";", close_paren + 1)
        if next_brace == -1 or (next_semicolon != -1 and next_semicolon < next_brace):
            continue
        body_end = find_matching(text, next_brace, "{", "}")
        if body_end == -1:
            errors.append(f"function {name or '<fallback>'} at line {source.line_for_index(start)} has unmatched body")
            continue

        signature = text[start:next_brace]
        visibility = ""
        for candidate in VISIBILITIES:
            if re.search(rf"\b{candidate}\b", signature):
                visibility = candidate
                break
        functions.append(
            FunctionDef(
                name=name or "<fallback>",
                file=source,
                start_index=start,
                body_start_index=next_brace,
                body_end_index=body_end,
                start_line=source.line_for_index(start),
                end_line=source.line_for_index(body_end),
                signature=signature,
                params=parse_params(text[open_paren + 1 : close_paren]),
                visibility=visibility,
                body_text=text[next_brace : body_end + 1],
            )
        )

    return functions, errors


def parse_constants(source: SourceFile) -> list[ConstantDef]:
    constants: list[ConstantDef] = []
    for line_no, line in enumerate(source.sanitized_lines, start=1):
        if "constant" not in line:
            continue
        match = re.search(r"\bconstant\s+([A-Za-z_][A-Za-z0-9_]*)\b", line)
        if not match:
            continue
        name = match.group(1)
        if FLOOR_CONSTANT_RE.match(name):
            constants.append(
                ConstantDef(
                    name=name,
                    file=source,
                    line=line_no,
                    evidence=source.source_line(line_no),
                )
            )
    return constants


def parse_source(path: Path) -> SourceFile:
    errors: list[str] = []
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        text = path.read_text(encoding="latin-1")
        errors.append("decoded as latin-1 after utf-8 failure")
    except OSError as exc:
        text = ""
        errors.append(f"read failed: {exc}")

    sanitized = strip_comments_preserve(text)
    source = SourceFile(
        path=path.resolve(),
        text=text,
        sanitized=sanitized,
        lines=text.splitlines(),
        sanitized_lines=sanitized.splitlines(),
        line_starts=build_line_starts(text),
        functions=[],
        constants=[],
        errors=errors,
    )
    functions, function_errors = parse_functions(source)
    source.functions = functions
    source.constants = parse_constants(source)
    source.errors.extend(function_errors)
    return source


def solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target.resolve()] if target.suffix == ".sol" else []
    if target.is_dir():
        return sorted(path.resolve() for path in target.rglob("*.sol") if path.is_file())
    return []


def is_externally_reachable(function: FunctionDef) -> bool:
    if function.visibility not in {"external", "public"}:
        return False
    return not any(re.search(rf"\b{word}\b", function.signature) for word in STATELESS_MUTABILITY)


def is_quantity_param(param: Param) -> bool:
    if re.search(r"\bu?int(?:[0-9]+)?\b", param.type_text):
        return True
    lowered = param.name.lower()
    return any(term in lowered for term in ("amount", "quantity", "shares", "liquidity", "assets"))


def is_output_value_effect_name(name: str) -> bool:
    lowered = name.lower()
    if "transferfrom" in lowered or "pull" in lowered or "burn" in lowered:
        return False
    return any(term in lowered for term in ("transfer", "send", "mint", "push", "withdraw", "redeem", "release"))


def is_input_value_effect_name(name: str) -> bool:
    lowered = name.lower()
    if "transferfrom" in lowered:
        return True
    return any(term in lowered for term in ("pull", "burn", "collect", "take"))


def call_names_in_line(line: str) -> list[str]:
    names: list[str] = []
    for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", line):
        name = match.group(1)
        if name in {"if", "for", "while", "require", "assert", "revert", "return", "emit"}:
            continue
        names.append(name)
    return names


def param_used_in_output_effect(function: FunctionDef, param: Param) -> bool:
    param_pattern = re.compile(rf"\b{re.escape(param.name)}\b")
    for line_no in range(function.start_line, function.end_line + 1):
        if line_no - 1 >= len(function.file.sanitized_lines):
            continue
        line = function.file.sanitized_lines[line_no - 1]
        if not param_pattern.search(line):
            continue
        if any(is_output_value_effect_name(name) for name in call_names_in_line(line)):
            return True
    return False


def variable_used_in_input_effect(function: FunctionDef, variable: str, assignment_line: int) -> bool:
    variable_pattern = re.compile(rf"\b{re.escape(variable)}\b")
    for line_no in range(assignment_line, function.end_line + 1):
        if line_no - 1 >= len(function.file.sanitized_lines):
            continue
        line = function.file.sanitized_lines[line_no - 1]
        if not variable_pattern.search(line):
            continue
        if any(is_input_value_effect_name(name) for name in call_names_in_line(line)):
            return True
    return False


def exact_output_params(function: FunctionDef) -> list[Param]:
    return [
        param
        for param in function.params
        if is_quantity_param(param) and param_used_in_output_effect(function, param)
    ]


def lhs_is_required_input(name: str) -> bool:
    lower = name.lower()
    return any(
        token in lower
        for token in ("amountin", "poolin", "tokenin", "sharein", "sharesin", "input", "requiredin")
    )


def is_reverse_helper(helper: str, statement: str) -> bool:
    helper_lower = helper.lower()
    if "ingiven" in helper_lower and "out" in helper_lower:
        return True
    if helper_lower in {"muldiv", "muldivdown", "muldivroundingdown", "bdiv", "bpow"}:
        return True
    if "inverse" in helper_lower and ("fixed" in statement.lower() or "muldiv" in statement.lower()):
        return True
    return False


def statement_has_contract_state(statement: str, function: FunctionDef) -> bool:
    if re.search(r"\b_[A-Za-z_][A-Za-z0-9_]*\b", statement):
        return True
    if re.search(r"\.\s*(?:balance|reserve|supply|totalsupply|weight|denorm|fee)\b", statement, flags=re.IGNORECASE):
        return True

    param_names = {param.name for param in function.params}
    state_terms = ("balance", "reserve", "supply", "weight", "liquidity", "invariant", "fee")
    for name in expression_names(statement):
        if name in param_names:
            continue
        lowered = name.lower()
        if any(term in lowered for term in state_terms):
            return True
    return False


def find_reverse_assignments(function: FunctionDef, output_params: Sequence[Param]) -> list[Assignment]:
    assignments: list[Assignment] = []
    for match in re.finditer(
        r"\b(?P<lhs>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<helper>[A-Za-z_][A-Za-z0-9_]*)\s*\(",
        function.body_text,
    ):
        lhs = match.group("lhs")
        helper = match.group("helper")
        semicolon = function.body_text.find(";", match.end())
        if semicolon == -1:
            continue
        statement = function.body_text[match.start() : semicolon + 1]
        line = function.file.line_for_index(function.body_start_index + match.start("lhs"))
        if not is_reverse_helper(helper, statement):
            continue
        if not lhs_is_required_input(lhs) and not variable_used_in_input_effect(function, lhs, line):
            continue
        if not any(re.search(rf"\b{re.escape(param.name)}\b", statement) for param in output_params):
            continue
        if not statement_has_contract_state(statement, function):
            continue
        assignments.append(Assignment(lhs=lhs, helper=helper, statement=statement, line=line))
    return assignments


def iter_require_statements(function: FunctionDef) -> Iterable[RequireStatement]:
    text = function.body_text
    for match in re.finditer(r"\brequire\s*\(", text):
        open_paren = text.find("(", match.start())
        close_paren = find_matching(text, open_paren, "(", ")")
        if close_paren == -1:
            continue
        semicolon = text.find(";", close_paren)
        if semicolon == -1:
            continue
        line = function.file.line_for_index(function.body_start_index + match.start())
        yield RequireStatement(
            statement=" ".join(text[match.start() : semicolon + 1].split()),
            line=line,
            evidence=function.file.source_line(line),
        )


def is_numeric_floor(expression: str) -> bool:
    cleaned = expression.strip().rstrip(")").strip()
    literal = re.match(r"^([0-9]+)(?:\s*(?:wei|gwei|ether|seconds|minutes|hours|days|weeks))?$", cleaned)
    if not literal:
        return False
    return int(literal.group(1)) > 1


def expression_names(expression: str) -> set[str]:
    return set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", expression))


def is_protocol_floor_expression(expression: str, function: FunctionDef) -> bool:
    names = expression_names(expression)
    param_names = {param.name for param in function.params}
    if names and names <= param_names:
        return False
    if any(FLOOR_CONSTANT_RE.match(name) for name in names):
        return True
    if is_numeric_floor(expression):
        return True
    return False


def lower_bound_rhs(statement: str, variable: str) -> list[str]:
    var = re.escape(variable)
    patterns = [
        rf"\b{var}\s*>=\s*([^,&|;]+)",
        rf"\b{var}\s*>\s*([^,&|;]+)",
        rf"([^,&|;]+)\s*<=\s*\b{var}\b",
        rf"([^,&|;]+)\s*<\s*\b{var}\b",
    ]
    results: list[str] = []
    for pattern in patterns:
        for match in re.finditer(pattern, statement):
            results.append(match.group(1).strip())
    return results


def has_nonzero_guard(statement: str, variable: str) -> bool:
    var = re.escape(variable)
    return any(
        re.search(pattern, statement)
        for pattern in (
            rf"\b{var}\s*!=\s*0\b",
            rf"\b0\s*!=\s*{var}\b",
            rf"\b{var}\s*>\s*0\b",
            rf"\b0\s*<\s*{var}\b",
            rf"\b{var}\s*>=\s*1\b",
            rf"\b1\s*<=\s*{var}\b",
        )
    )


def has_caller_slippage_bound(statement: str, variable: str, function: FunctionDef) -> bool:
    var = re.escape(variable)
    for param in function.params:
        pname = re.escape(param.name)
        lowered = param.name.lower()
        if not any(token in lowered for token in ("max", "limit", "slippage")):
            continue
        if re.search(rf"\b{var}\s*<=\s*{pname}\b", statement):
            return True
        if re.search(rf"\b{pname}\s*>=\s*{var}\b", statement):
            return True
    return False


def upper_bound_rhs(statement: str, variable: str) -> list[str]:
    var = re.escape(variable)
    patterns = [
        rf"\b{var}\s*<=\s*([^,&|;]+)",
        rf"\b{var}\s*<\s*([^,&|;]+)",
        rf"([^,&|;]+)\s*>=\s*\b{var}\b",
        rf"([^,&|;]+)\s*>\s*\b{var}\b",
    ]
    results: list[str] = []
    for pattern in patterns:
        for match in re.finditer(pattern, statement):
            results.append(match.group(1).strip())
    return results


def is_ratio_ceiling_expression(expression: str) -> bool:
    names = expression_names(expression)
    return any(re.search(r"(?:^|_)MAX(?:IMUM)?_|MAX(?:IMUM)?|RATIO", name, flags=re.IGNORECASE) for name in names)


def has_upper_comparison(statement: str, variable: str) -> bool:
    var = re.escape(variable)
    patterns = (
        rf"\b{var}\s*<=",
        rf"\b{var}\s*<",
        rf">=\s*\b{var}\b",
        rf">\s*\b{var}\b",
    )
    return any(re.search(pattern, statement) for pattern in patterns)


def has_upper_ratio_bound(statement: str, variable: str) -> bool:
    if any(is_ratio_ceiling_expression(rhs) for rhs in upper_bound_rhs(statement, variable)):
        return True
    return has_upper_comparison(statement, variable) and is_ratio_ceiling_expression(statement)


def has_absolute_input_floor(statement: str, variable: str, function: FunctionDef) -> bool:
    if has_nonzero_guard(statement, variable):
        return not NON_ZERO_GUARD_IS_NOT_FLOOR
    return any(is_protocol_floor_expression(rhs, function) for rhs in lower_bound_rhs(statement, variable))


def has_reserve_or_balance_floor(function: FunctionDef) -> bool:
    for req in iter_require_statements(function):
        stmt = req.statement
        if not re.search(r"\b(balance|reserve)[A-Za-z0-9_]*\b", stmt, flags=re.IGNORECASE):
            continue
        if "<=" in stmt and ">=" not in stmt:
            continue
        if re.search(r"\b(?:MIN_(?:BALANCE|RESERVE)[A-Z0-9_]*|[A-Z0-9_]+_FLOOR)\b", stmt):
            return True
        if re.search(r"\b(balance|reserve)[A-Za-z0-9_]*\s*>\s*[1-9][0-9]+", stmt, flags=re.IGNORECASE):
            return True
        if re.search(r"[1-9][0-9]+\s*<\s*\b(balance|reserve)[A-Za-z0-9_]*\b", stmt, flags=re.IGNORECASE):
            return True
    return False


def has_roundtrip_or_relative_validation(
    function: FunctionDef,
    input_var: str,
    output_params: Sequence[Param],
    assignment_line: int,
) -> bool:
    output_names = [param.name for param in output_params]
    for req in iter_require_statements(function):
        if req.line < assignment_line:
            continue
        stmt = req.statement
        if not re.search(rf"\b{re.escape(input_var)}\b", stmt):
            continue
        if not any(re.search(rf"\b{re.escape(name)}\b", stmt) for name in output_names):
            continue
        if has_nonzero_guard(stmt, input_var) or has_caller_slippage_bound(stmt, input_var, function):
            continue
        if has_upper_ratio_bound(stmt, input_var):
            continue
        if any(token.lower() in stmt.lower() for token in ("bdiv", "muldiv", "spotprice", "round", "error", "invariant", "k")):
            return True
    return False


def insufficient_guard_explanations(
    function: FunctionDef,
    input_var: str,
    output_params: Sequence[Param],
    assignment_line: int,
) -> list[str]:
    explanations: list[str] = []
    output_names = [param.name for param in output_params]
    for req in iter_require_statements(function):
        stmt = req.statement
        if req.line >= assignment_line and re.search(rf"\b{re.escape(input_var)}\b", stmt):
            if has_nonzero_guard(stmt, input_var):
                explanations.append(
                    f"line {req.line}: `{req.evidence}` is only a non-zero guard; it admits 1 wei/1 satoshi and is not an absolute minimum-input floor"
                )
            elif has_caller_slippage_bound(stmt, input_var, function):
                explanations.append(
                    f"line {req.line}: `{req.evidence}` is a caller-supplied slippage cap, not a protocol floor"
                )
            elif has_upper_ratio_bound(stmt, input_var):
                explanations.append(
                    f"line {req.line}: `{req.evidence}` is an upper bound on input size, not a lower floor against dust reserves"
                )
        for output_name in output_names:
            if re.search(rf"\b{re.escape(output_name)}\b", stmt) and has_upper_ratio_bound(stmt, output_name):
                explanations.append(
                    f"line {req.line}: `{req.evidence}` is an upper bound on the caller-specified output, not a floor on the reverse-computed input"
                )
    return explanations


def has_unknown_input_guard(function: FunctionDef, input_var: str, assignment_line: int) -> bool:
    for req in iter_require_statements(function):
        if req.line < assignment_line:
            continue
        stmt = req.statement
        if not re.search(rf"\b{re.escape(input_var)}\b", stmt):
            continue
        if has_nonzero_guard(stmt, input_var):
            continue
        if has_caller_slippage_bound(stmt, input_var, function):
            continue
        if has_upper_ratio_bound(stmt, input_var):
            continue
        if has_absolute_input_floor(stmt, input_var, function):
            continue
        return True
    return False


def detect_rule1(sources: Sequence[SourceFile]) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    seen: set[tuple[str, str, int, str]] = set()

    for source in sources:
        for function in source.functions:
            if not is_externally_reachable(function):
                continue
            output_params = exact_output_params(function)
            if not output_params:
                continue
            assignments = find_reverse_assignments(function, output_params)
            for assignment in assignments:
                guard_explanations = insufficient_guard_explanations(
                    function,
                    assignment.lhs,
                    output_params,
                    assignment.line,
                )
                has_input_floor = any(
                    has_absolute_input_floor(req.statement, assignment.lhs, function)
                    for req in iter_require_statements(function)
                    if req.line >= assignment.line and re.search(rf"\b{re.escape(assignment.lhs)}\b", req.statement)
                )
                if has_input_floor:
                    continue
                if has_unknown_input_guard(function, assignment.lhs, assignment.line):
                    continue
                if has_reserve_or_balance_floor(function):
                    continue
                if has_roundtrip_or_relative_validation(function, assignment.lhs, output_params, assignment.line):
                    continue
                if not guard_explanations:
                    guard_explanations.append(
                        "no absolute minimum-input, reserve floor, or round-trip validation was found after the inverse computation"
                    )

                key = (str(source.path), function.name, assignment.line, assignment.lhs)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    {
                        "rule_id": RULE1_ID,
                        "title": "Exact-output inverse computation lacks an absolute input floor",
                        "severity": "HIGH",
                        "file": str(source.path),
                        "line": assignment.line,
                        "function": function.name,
                        "evidence": source.source_line(assignment.line),
                        "why_not_a_floor": "; ".join(guard_explanations),
                        "input_variable": assignment.lhs,
                        "output_parameter": ", ".join(param.name for param in output_params),
                        "reverse_helper": assignment.helper,
                    }
                )

    return findings


def function_is_admin_or_config_gated(function: FunctionDef) -> bool:
    signature = function.signature
    name = function.name.lower()
    if re.search(
        r"\bonly(?:Owner|Admin|Role|Controller|Governance|Governor|Keeper|Manager|Factory)\b",
        signature,
        flags=re.IGNORECASE,
    ):
        return True
    if re.search(r"\b(?:requiresAuth|auth|authorized)\b", signature, flags=re.IGNORECASE):
        return True
    if name in {"bind", "rebind", "initialize", "initialise", "configure", "finalize"}:
        return True
    if name.startswith(("set", "config", "init")):
        return True
    body = function.body_text
    admin_guard_patterns = (
        r"require\s*\(\s*msg\.sender\s*==\s*[^;]*(?:owner|controller|admin|govern|manager|factory|role)",
        r"require\s*\(\s*[^;]*(?:owner|controller|admin|govern|manager|factory|role)[^;]*==\s*msg\.sender",
        r"\bhasRole\s*\(",
        r"\bonlyRole\s*\(",
        r"\b_isAuthorized\s*\(",
    )
    return any(re.search(pattern, body, flags=re.IGNORECASE) for pattern in admin_guard_patterns)


def floor_target_terms(constant_name: str) -> list[str]:
    lowered = constant_name.lower()
    terms: list[str] = []
    if "balance" in lowered:
        terms.append("balance")
    if "reserve" in lowered:
        terms.append("reserve")
    if "liquidity" in lowered:
        terms.extend(("liquidity", "totalsupply"))
    if "floor" in lowered and not terms:
        terms.extend(("balance", "reserve"))
    return terms or ["balance", "reserve"]


def line_decreases_target(line: str, terms: Sequence[str]) -> bool:
    lower = line.lower()
    if not any(term in lower for term in terms):
        return False
    if "-=" in lower or "--" in lower:
        return True
    assign = re.search(r"(?P<lhs>[^=<>!]+)=\s*(?P<rhs>.+);?", lower)
    if not assign:
        return False
    lhs = assign.group("lhs")
    rhs = assign.group("rhs")
    if not any(term in lhs for term in terms):
        return False
    return "bsub(" in rhs or ".sub(" in rhs or re.search(r"\s-\s", rhs) is not None


def ungated_function_decreases_target(function: FunctionDef, constant_name: str) -> bool:
    if not is_externally_reachable(function) or function_is_admin_or_config_gated(function):
        return False
    terms = floor_target_terms(constant_name)
    return any(line_decreases_target(line, terms) for _, line in function.body_lines)


def detect_rule2(sources: Sequence[SourceFile]) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    constants = [constant for source in sources for constant in source.constants]
    functions = [function for source in sources for function in source.functions]

    for constant in constants:
        refs: list[tuple[FunctionDef, int, str]] = []
        pattern = re.compile(rf"\b{re.escape(constant.name)}\b")
        for function in functions:
            for line_no, line in function.body_lines:
                sanitized_line = function.file.sanitized_lines[line_no - 1] if line_no - 1 < len(function.file.sanitized_lines) else line
                if pattern.search(sanitized_line):
                    refs.append((function, line_no, function.file.source_line(line_no)))

        if not refs:
            continue
        if not all(function_is_admin_or_config_gated(function) for function, _, _ in refs):
            continue

        reference_files = {function.file.path for function, _, _ in refs}
        decreasing_functions = [
            function.name
            for function in functions
            if function.file.path in reference_files
            if ungated_function_decreases_target(function, constant.name)
        ]
        if not decreasing_functions:
            continue

        function, line_no, evidence = refs[0]
        findings.append(
            {
                "rule_id": RULE2_ID,
                "title": "Invariant floor constant is only referenced from admin/config code",
                "severity": "MEDIUM",
                "file": str(function.file.path),
                "line": line_no,
                "function": function.name,
                "evidence": evidence,
                "constant": constant.name,
                "declared_at": f"{constant.file.path}:{constant.line}",
                "decreased_by_ungated_functions": sorted(set(decreasing_functions)),
            }
        )

    return findings


def status_payload(
    target: Path,
    solidity_paths: Sequence[Path],
    sources: Sequence[SourceFile],
    findings: Sequence[dict[str, object]],
) -> dict[str, object]:
    parse_errors = [
        {"file": str(source.path), "errors": source.errors}
        for source in sources
        if source.errors
    ]

    base: dict[str, object] = {
        "schema": "openwatch.findings.v1",
        "tool": TOOL_NAME,
        "target": str(target.resolve()),
        "scanned_files": [str(path) for path in solidity_paths],
        "findings": list(findings),
        "parse_errors": parse_errors,
        "non_finding_outcomes": [],
    }

    if findings:
        base["status"] = "FINDINGS"
        base["finding_count"] = len(findings)
        if parse_errors:
            base["non_finding_outcomes"] = [{"status": "UNPARSEABLE", "files": parse_errors}]
        return base

    if not solidity_paths:
        base["status"] = "NO_SOLIDITY_FILES_FOUND"
        base["finding_count"] = None
        base["non_finding_outcomes"] = [
            {"status": "NO_SOLIDITY_FILES_FOUND", "detail": "target contained no .sol files"}
        ]
        return base

    if parse_errors:
        base["status"] = "UNPARSEABLE"
        base["finding_count"] = None
        base["non_finding_outcomes"] = [{"status": "UNPARSEABLE", "files": parse_errors}]
        return base

    base["status"] = "SCANNED_CLEAN"
    base["finding_count"] = 0
    base["non_finding_outcomes"] = [
        {"status": "SCANNED_CLEAN", "detail": "no matching exact-output inverse rounding leads found"}
    ]
    return base


def scan(target: Path) -> dict[str, object]:
    solidity_paths = solidity_files(target)
    sources = [parse_source(path) for path in solidity_paths]
    findings: list[dict[str, object]] = []
    findings.extend(detect_rule1(sources))
    findings.extend(detect_rule2(sources))
    findings.sort(key=lambda item: (str(item["file"]), int(item["line"]), str(item["rule_id"])))
    return status_payload(target, solidity_paths, sources, findings)


def format_human(payload: dict[str, object]) -> str:
    lines = [
        str(payload["tool"]),
        f"status: {payload['status']}",
        f"target: {payload['target']}",
    ]
    if payload.get("finding_count") is not None:
        lines.append(f"finding_count: {payload['finding_count']}")
    for finding in payload.get("findings", []):
        lines.append(
            f"{finding['severity']} {finding['rule_id']} {finding['file']}:{finding['line']} {finding['function']}"
        )
        lines.append(f"  evidence: {finding['evidence']}")
        if finding["rule_id"] == RULE1_ID:
            lines.append(f"  why_not_a_floor: {finding['why_not_a_floor']}")
    for outcome in payload.get("non_finding_outcomes", []):
        lines.append(f"outcome: {outcome['status']}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detect exact-output inverse rounding leads in Solidity sources.")
    parser.add_argument("target", help="Solidity file or directory to scan")
    parser.add_argument("--json", action="store_true", help="emit JSON (default)")
    parser.add_argument("--human", action="store_true", help="emit a compact human-readable report")
    parser.add_argument("--enforce", action="store_true", help="exit 1 when any HIGH severity finding is present")
    args = parser.parse_args(argv)

    target = Path(args.target).resolve()
    payload = display_paths(scan(target), target, args.target)
    if args.human and not args.json:
        print(format_human(payload))
    else:
        print(json.dumps(payload, indent=2, sort_keys=True))

    if args.enforce and any(finding.get("severity") == "HIGH" for finding in payload.get("findings", [])):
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
