#!/usr/bin/env python3
"""Detect Solidity overflowing constants read in checked and unchecked contexts.

The detector is intentionally read-only and stdlib-only. It performs lexical
analysis sufficient for an audit moat: comments and strings are blanked, brace
ranges are balanced, integer constant declarations are found, supported
compile-time integer expressions are evaluated, and identifier read sites are
classified by whether they occur inside an unchecked block.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from bisect import bisect_right
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


TOOL_NAME = "constant-read-site-checked-semantics-audit"
RELEASE_URL = "https://www.soliditylang.org/blog/2026/09/10/solidity-0.8.37-release-announcement/"

SEVERITY_ORDER = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "ERROR": 4,
}

IDENT_RE = r"[A-Za-z_][A-Za-z0-9_]*"
DECL_RE = re.compile(
    rf"\b(?P<type>u?int(?:\d{{1,3}})?)\b"
    rf"(?P<middle>[^;{{}}=]*?)"
    rf"\bconstant\b"
    rf"(?P<tail>[^;{{}}=]*?)"
    rf"\b(?P<name>{IDENT_RE})\s*=",
    re.DOTALL,
)

UNIT_MULTIPLIERS = {
    "wei": 1,
    "gwei": 10**9,
    "ether": 10**18,
    "seconds": 1,
    "minutes": 60,
    "hours": 60 * 60,
    "days": 24 * 60 * 60,
    "weeks": 7 * 24 * 60 * 60,
}


@dataclass
class ParseIssue:
    status: str
    message: str
    position: int


@dataclass
class ConstantDecl:
    name: str
    type_name: str
    start: int
    name_pos: int
    expr_start: int
    expr_end: int
    statement_end: int
    initializer: str
    value: Optional[Fraction] = None
    eval_error: Optional[str] = None


@dataclass
class Token:
    kind: str
    value: str
    position: int


class EvalError(Exception):
    pass


def line_starts(text: str) -> List[int]:
    starts = [0]
    for match in re.finditer(r"\n", text):
        starts.append(match.end())
    return starts


def location(starts: Sequence[int], position: int) -> Tuple[int, int]:
    line = bisect_right(starts, position)
    col = position - starts[line - 1] + 1
    return line, col


def status(name: str, severity: str, message: str, **extra: object) -> Dict[str, object]:
    item: Dict[str, object] = {
        "status": name,
        "severity": severity,
        "message": message,
    }
    item.update(extra)
    return item


def highest_severity(statuses: Sequence[Dict[str, object]]) -> str:
    if not statuses:
        return "INFO"
    return max((str(item["severity"]) for item in statuses), key=lambda s: SEVERITY_ORDER[s])


def blank_span(chars: List[str], start: int, end: int) -> None:
    for index in range(start, end):
        if chars[index] != "\n":
            chars[index] = " "


def sanitize_source(text: str) -> Tuple[str, List[ParseIssue]]:
    chars = list(text)
    issues: List[ParseIssue] = []
    index = 0
    length = len(text)

    while index < length:
        char = text[index]
        next_char = text[index + 1] if index + 1 < length else ""

        if char == "/" and next_char == "/":
            end = text.find("\n", index + 2)
            if end == -1:
                end = length
            blank_span(chars, index, end)
            index = end
            continue

        if char == "/" and next_char == "*":
            end = text.find("*/", index + 2)
            if end == -1:
                blank_span(chars, index, length)
                issues.append(
                    ParseIssue("UNPARSEABLE", "unterminated block comment", index)
                )
                break
            blank_span(chars, index, end + 2)
            index = end + 2
            continue

        if char in ("'", '"'):
            quote = char
            end = index + 1
            escaped = False
            closed = False
            while end < length:
                current = text[end]
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == quote:
                    closed = True
                    end += 1
                    break
                end += 1
            if not closed:
                blank_span(chars, index, length)
                issues.append(
                    ParseIssue("UNPARSEABLE", "unterminated string literal", index)
                )
                break
            blank_span(chars, index, end)
            index = end
            continue

        index += 1

    return "".join(chars), issues


def delimiter_pairs(cleaned: str) -> Tuple[Dict[int, int], List[ParseIssue]]:
    opener_for = {")": "(", "]": "[", "}": "{"}
    closer_for = {"(": ")", "[": "]", "{": "}"}
    stack: List[Tuple[str, int]] = []
    pairs: Dict[int, int] = {}
    issues: List[ParseIssue] = []

    for index, char in enumerate(cleaned):
        if char in closer_for:
            stack.append((char, index))
        elif char in opener_for:
            if not stack or stack[-1][0] != opener_for[char]:
                issues.append(
                    ParseIssue("UNPARSEABLE", f"mismatched delimiter {char!r}", index)
                )
                continue
            opener, opener_index = stack.pop()
            if opener == "{":
                pairs[opener_index] = index

    for opener, opener_index in stack:
        issues.append(
            ParseIssue(
                "UNPARSEABLE",
                f"unclosed delimiter {opener!r}; expected {closer_for[opener]!r}",
                opener_index,
            )
        )

    return pairs, issues


def unchecked_ranges(cleaned: str, brace_pairs: Dict[int, int]) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    for match in re.finditer(r"\bunchecked\b", cleaned):
        index = match.end()
        while index < len(cleaned) and cleaned[index].isspace():
            index += 1
        if index < len(cleaned) and cleaned[index] == "{" and index in brace_pairs:
            ranges.append((index, brace_pairs[index] + 1))
    ranges.sort()
    return ranges


def in_any_range(position: int, ranges: Sequence[Tuple[int, int]]) -> bool:
    for start, end in ranges:
        if position < start:
            return False
        if start <= position < end:
            return True
    return False


def in_decl_range(position: int, declarations: Sequence[ConstantDecl]) -> bool:
    for decl in declarations:
        if decl.start <= position <= decl.statement_end:
            return True
    return False


def find_statement_end(cleaned: str, start: int) -> Optional[int]:
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    for index in range(start, len(cleaned)):
        char = cleaned[index]
        if char == "(":
            paren_depth += 1
        elif char == ")":
            paren_depth -= 1
        elif char == "[":
            bracket_depth += 1
        elif char == "]":
            bracket_depth -= 1
        elif char == "{":
            brace_depth += 1
        elif char == "}":
            brace_depth -= 1
        elif char == ";" and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            return index
    return None


def int_type_info(type_name: str) -> Optional[Tuple[bool, int]]:
    if type_name.startswith("uint"):
        bits_text = type_name[4:]
        signed = False
    elif type_name.startswith("int"):
        bits_text = type_name[3:]
        signed = True
    else:
        return None

    bits = 256 if bits_text == "" else int(bits_text)
    if bits < 8 or bits > 256 or bits % 8 != 0:
        return None
    return signed, bits


def type_bounds(type_name: str) -> Tuple[int, int]:
    info = int_type_info(type_name)
    if info is None:
        raise EvalError(f"unsupported integer type {type_name!r}")
    signed, bits = info
    if signed:
        return -(2 ** (bits - 1)), 2 ** (bits - 1) - 1
    return 0, 2**bits - 1


def cast_to_type(value: Fraction, type_name: str) -> Fraction:
    if value.denominator != 1:
        raise EvalError(f"cannot cast non-integer value to {type_name}")
    integer = int(value)
    signed, bits = int_type_info(type_name) or (False, 0)
    modulus = 2**bits
    wrapped = integer % modulus
    if signed and wrapped >= 2 ** (bits - 1):
        wrapped -= modulus
    return Fraction(wrapped)


def tokenize_expression(expression: str) -> List[Token]:
    tokens: List[Token] = []
    index = 0
    length = len(expression)

    while index < length:
        char = expression[index]
        if char.isspace():
            index += 1
            continue

        if char.isdigit() or (char == "." and index + 1 < length and expression[index + 1].isdigit()):
            start = index
            if expression.startswith(("0x", "0X"), index):
                index += 2
                while index < length and (
                    expression[index].isdigit()
                    or expression[index].lower() in "abcdef"
                    or expression[index] == "_"
                ):
                    index += 1
            else:
                while index < length and (expression[index].isdigit() or expression[index] == "_"):
                    index += 1
                if index < length and expression[index] == ".":
                    index += 1
                    while index < length and (expression[index].isdigit() or expression[index] == "_"):
                        index += 1
                if index < length and expression[index] in "eE":
                    exp_index = index + 1
                    if exp_index < length and expression[exp_index] in "+-":
                        exp_index += 1
                    exp_start = exp_index
                    while exp_index < length and (
                        expression[exp_index].isdigit() or expression[exp_index] == "_"
                    ):
                        exp_index += 1
                    if exp_index == exp_start:
                        raise EvalError("malformed numeric exponent")
                    index = exp_index
            tokens.append(Token("NUMBER", expression[start:index], start))
            continue

        if char.isalpha() or char == "_":
            start = index
            index += 1
            while index < length and (expression[index].isalnum() or expression[index] == "_"):
                index += 1
            tokens.append(Token("IDENT", expression[start:index], start))
            continue

        two = expression[index : index + 2]
        if two in ("**", "<<", ">>"):
            tokens.append(Token("OP", two, index))
            index += 2
            continue

        if char in "+-*/%&|^~().":
            tokens.append(Token("OP", char, index))
            index += 1
            continue

        raise EvalError(f"unsupported token {char!r}")

    tokens.append(Token("EOF", "", length))
    return tokens


class ExpressionParser:
    def __init__(self, tokens: Sequence[Token], symbols: Dict[str, Fraction]):
        self.tokens = tokens
        self.symbols = symbols
        self.index = 0

    def current(self) -> Token:
        return self.tokens[self.index]

    def accept(self, value: str) -> bool:
        if self.current().value == value:
            self.index += 1
            return True
        return False

    def expect(self, value: str) -> None:
        if not self.accept(value):
            raise EvalError(f"expected {value!r}")

    def parse(self) -> Fraction:
        value = self.parse_bitor()
        if self.current().kind != "EOF":
            raise EvalError(f"unexpected token {self.current().value!r}")
        return value

    def parse_bitor(self) -> Fraction:
        value = self.parse_bitxor()
        while self.accept("|"):
            value = integral(value) | integral(self.parse_bitxor())
            value = Fraction(value)
        return value

    def parse_bitxor(self) -> Fraction:
        value = self.parse_bitand()
        while self.accept("^"):
            value = integral(value) ^ integral(self.parse_bitand())
            value = Fraction(value)
        return value

    def parse_bitand(self) -> Fraction:
        value = self.parse_shift()
        while self.accept("&"):
            value = integral(value) & integral(self.parse_shift())
            value = Fraction(value)
        return value

    def parse_shift(self) -> Fraction:
        value = self.parse_add()
        while self.current().value in ("<<", ">>"):
            op = self.current().value
            self.index += 1
            amount = integral(self.parse_add())
            if amount < 0:
                raise EvalError("negative shift amount")
            if op == "<<":
                value = Fraction(integral(value) << amount)
            else:
                value = Fraction(integral(value) >> amount)
        return value

    def parse_add(self) -> Fraction:
        value = self.parse_mul()
        while self.current().value in ("+", "-"):
            op = self.current().value
            self.index += 1
            rhs = self.parse_mul()
            value = value + rhs if op == "+" else value - rhs
        return value

    def parse_mul(self) -> Fraction:
        value = self.parse_power()
        while self.current().value in ("*", "/", "%"):
            op = self.current().value
            self.index += 1
            rhs = self.parse_power()
            if rhs == 0:
                raise EvalError("division by zero")
            if op == "*":
                value *= rhs
            elif op == "/":
                value = trunc_div(value, rhs)
            else:
                value = trunc_mod(value, rhs)
        return value

    def parse_power(self) -> Fraction:
        value = self.parse_unary()
        if self.accept("**"):
            exponent = integral(self.parse_power())
            if exponent < 0:
                raise EvalError("negative exponent")
            if exponent > 4096 and abs(value) > 1:
                raise EvalError("exponent too large for bounded evaluation")
            value = value**exponent
        return value

    def parse_unary(self) -> Fraction:
        if self.accept("+"):
            return self.parse_unary()
        if self.accept("-"):
            return -self.parse_unary()
        if self.accept("~"):
            return Fraction(~integral(self.parse_unary()))
        return self.parse_primary()

    def parse_primary(self) -> Fraction:
        token = self.current()

        if token.kind == "NUMBER":
            self.index += 1
            return self.parse_unit_suffix(parse_number(token.value))

        if token.kind == "IDENT":
            self.index += 1
            name = token.value

            if name == "type" and self.accept("("):
                type_token = self.current()
                if type_token.kind != "IDENT" or int_type_info(type_token.value) is None:
                    raise EvalError("unsupported type() operand")
                self.index += 1
                self.expect(")")
                self.expect(".")
                member = self.current()
                if member.kind != "IDENT" or member.value not in ("min", "max"):
                    raise EvalError("expected type(...).min or type(...).max")
                self.index += 1
                low, high = type_bounds(type_token.value)
                return Fraction(low if member.value == "min" else high)

            if int_type_info(name) is not None and self.accept("("):
                value = self.parse_bitor()
                self.expect(")")
                return cast_to_type(value, name)

            if name not in self.symbols:
                raise EvalError(f"unknown identifier {name!r}")
            return self.parse_unit_suffix(self.symbols[name])

        if self.accept("("):
            value = self.parse_bitor()
            self.expect(")")
            return self.parse_unit_suffix(value)

        raise EvalError(f"unexpected token {token.value!r}")

    def parse_unit_suffix(self, value: Fraction) -> Fraction:
        while self.current().kind == "IDENT" and self.current().value in UNIT_MULTIPLIERS:
            value *= UNIT_MULTIPLIERS[self.current().value]
            self.index += 1
        return value


def integral(value: Fraction) -> int:
    if value.denominator != 1:
        raise EvalError("integer operation used with rational value")
    return int(value)


def trunc_div(left: Fraction, right: Fraction) -> Fraction:
    quotient = abs(left) / abs(right)
    integer = quotient.numerator // quotient.denominator
    if (left < 0) != (right < 0):
        integer = -integer
    return Fraction(integer)


def trunc_mod(left: Fraction, right: Fraction) -> Fraction:
    return left - trunc_div(left, right) * right


def parse_number(text: str) -> Fraction:
    compact = text.replace("_", "")
    if compact.startswith(("0x", "0X")):
        return Fraction(int(compact, 16))
    return Fraction(compact)


def evaluate_expression(expression: str, symbols: Dict[str, Fraction]) -> Fraction:
    parser = ExpressionParser(tokenize_expression(expression), symbols)
    return parser.parse()


def discover_declarations(cleaned: str) -> Tuple[List[ConstantDecl], List[ParseIssue]]:
    declarations: List[ConstantDecl] = []
    issues: List[ParseIssue] = []

    for match in DECL_RE.finditer(cleaned):
        type_name = match.group("type")
        if int_type_info(type_name) is None:
            continue

        expr_start = match.end()
        statement_end = find_statement_end(cleaned, expr_start)
        if statement_end is None:
            issues.append(
                ParseIssue(
                    "UNPARSEABLE",
                    f"constant declaration for {match.group('name')!r} has no terminating semicolon",
                    match.start(),
                )
            )
            continue

        name = match.group("name")
        declarations.append(
            ConstantDecl(
                name=name,
                type_name=type_name,
                start=match.start(),
                name_pos=match.start("name"),
                expr_start=expr_start,
                expr_end=statement_end,
                statement_end=statement_end,
                initializer=cleaned[expr_start:statement_end],
            )
        )

    return declarations, issues


def evaluate_declarations(declarations: List[ConstantDecl]) -> None:
    name_counts: Dict[str, int] = {}
    for decl in declarations:
        name_counts[decl.name] = name_counts.get(decl.name, 0) + 1

    unresolved = set(range(len(declarations)))
    last_errors: Dict[int, str] = {}

    while unresolved:
        progressed = False
        symbols = {
            decl.name: decl.value
            for decl in declarations
            if decl.value is not None and name_counts[decl.name] == 1
        }

        for index in list(unresolved):
            decl = declarations[index]
            try:
                decl.value = evaluate_expression(decl.initializer, symbols)
                decl.eval_error = None
                unresolved.remove(index)
                progressed = True
            except EvalError as exc:
                last_errors[index] = str(exc)

        if not progressed:
            break

    for index in unresolved:
        declarations[index].eval_error = last_errors.get(index, "initializer could not be evaluated")


def is_overflowing(decl: ConstantDecl) -> bool:
    if decl.value is None:
        return False
    low, high = type_bounds(decl.type_name)
    return decl.value < low or decl.value > high


def read_sites(
    cleaned: str,
    name: str,
    declarations: Sequence[ConstantDecl],
    unchecked: Sequence[Tuple[int, int]],
) -> Tuple[List[int], List[int]]:
    checked_reads: List[int] = []
    unchecked_reads: List[int] = []
    pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])")

    for match in pattern.finditer(cleaned):
        position = match.start()
        if in_decl_range(position, declarations):
            continue
        if in_any_range(position, unchecked):
            unchecked_reads.append(position)
        else:
            checked_reads.append(position)

    return checked_reads, unchecked_reads


def format_value(value: Optional[Fraction]) -> Optional[str]:
    if value is None:
        return None
    if value.denominator == 1:
        return str(value.numerator)
    return f"{value.numerator}/{value.denominator}"


def scan_file(path: Path) -> Tuple[List[Dict[str, object]], List[Dict[str, object]], int]:
    statuses: List[Dict[str, object]] = []
    findings: List[Dict[str, object]] = []

    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        statuses.append(
            status(
                "UNPARSEABLE",
                "ERROR",
                f"could not read Solidity source: {exc}",
                file=str(path),
            )
        )
        return statuses, findings, 0

    starts = line_starts(text)
    cleaned, sanitize_issues = sanitize_source(text)
    brace_pairs, delimiter_issues = delimiter_pairs(cleaned)
    declarations, declaration_issues = discover_declarations(cleaned)

    parse_issues = sanitize_issues + delimiter_issues + declaration_issues
    for issue in parse_issues:
        line, col = location(starts, min(issue.position, max(len(text) - 1, 0)))
        statuses.append(
            status(
                "UNPARSEABLE",
                "ERROR",
                issue.message,
                file=str(path),
                line=line,
                column=col,
            )
        )

    if parse_issues:
        return statuses, findings, len(declarations)

    evaluate_declarations(declarations)

    unevaluated = [decl for decl in declarations if decl.eval_error is not None]
    if unevaluated:
        statuses.append(
            status(
                "CONSTANT_INITIALIZER_UNEVALUATED",
                "INFO",
                "one or more integer constant initializers could not be evaluated by the detector",
                file=str(path),
                count=len(unevaluated),
                constants=[
                    {
                        "name": decl.name,
                        "type": decl.type_name,
                        "reason": decl.eval_error,
                        "line": location(starts, decl.name_pos)[0],
                        "column": location(starts, decl.name_pos)[1],
                    }
                    for decl in unevaluated
                ],
            )
        )

    ranges = unchecked_ranges(cleaned, brace_pairs)

    for decl in declarations:
        if not is_overflowing(decl):
            continue

        checked_reads, unchecked_reads = read_sites(cleaned, decl.name, declarations, ranges)
        if checked_reads and unchecked_reads:
            line, col = location(starts, decl.name_pos)
            low, high = type_bounds(decl.type_name)
            findings.append(
                {
                    "status": "OVERFLOWING_CONSTANT_READ_IN_CHECKED_AND_UNCHECKED_CONTEXTS",
                    "severity": "HIGH",
                    "file": str(path),
                    "line": line,
                    "column": col,
                    "constant": decl.name,
                    "declared_type": decl.type_name,
                    "initializer_value": format_value(decl.value),
                    "why": (
                        f"Constant `{decl.name}` initializes outside its declared `{decl.type_name}` "
                        "range and is read in both checked and unchecked code, which matches the "
                        "constant code-generation issue described in the Solidity release notes."
                    ),
                    "type_min": str(low),
                    "type_max": str(high),
                    "checked_read_sites": [
                        {
                            "line": location(starts, position)[0],
                            "column": location(starts, position)[1],
                        }
                        for position in checked_reads
                    ],
                    "unchecked_read_sites": [
                        {
                            "line": location(starts, position)[0],
                            "column": location(starts, position)[1],
                        }
                        for position in unchecked_reads
                    ],
                    "source_unit": str(path),
                    "pipeline_from_primary_source": "IR pipeline / via-IR code generation",
                    "affected_versions_from_primary_source": "not stated",
                    "severity_from_primary_source": "not assigned for this item",
                }
            )

    return statuses, findings, len(declarations)


def collect_sources(target: Path) -> Tuple[List[Path], List[Dict[str, object]]]:
    statuses: List[Dict[str, object]] = []

    if not target.exists():
        statuses.append(
            status(
                "NO_FILES_FOUND",
                "ERROR",
                "target path does not exist",
                target=str(target),
            )
        )
        return [], statuses

    if target.is_file():
        if target.suffix == ".sol":
            return [target], statuses
        statuses.append(
            status(
                "NO_SOLIDITY_SOURCES",
                "ERROR",
                "target file is not a .sol Solidity source",
                target=str(target),
            )
        )
        return [], statuses

    if target.is_dir():
        sources = sorted(path for path in target.rglob("*.sol") if path.is_file())
        if sources:
            return sources, statuses
        statuses.append(
            status(
                "NO_SOLIDITY_SOURCES",
                "ERROR",
                "target directory contains no .sol Solidity sources",
                target=str(target),
            )
        )
        return [], statuses

    statuses.append(
        status(
            "NO_FILES_FOUND",
            "ERROR",
            "target path is neither a regular file nor a directory",
            target=str(target),
        )
    )
    return [], statuses


def build_report(target: Path) -> Dict[str, object]:
    sources, statuses = collect_sources(target)
    findings: List[Dict[str, object]] = []
    constants_examined = 0

    statuses.append(
        status(
            "FILES_SCANNED",
            "INFO",
            "Solidity files scanned",
            count=len(sources),
        )
    )

    for source in sources:
        file_statuses, file_findings, file_constants = scan_file(source)
        statuses.extend(file_statuses)
        findings.extend(file_findings)
        constants_examined += file_constants

    if findings:
        statuses.append(
            status(
                "OVERFLOWING_CONSTANT_READ_IN_CHECKED_AND_UNCHECKED_CONTEXTS",
                "HIGH",
                "overflowing constants were read in both checked and unchecked contexts",
                count=len(findings),
            )
        )
    elif sources and not any(str(item["severity"]) in ("HIGH", "ERROR") for item in statuses):
        statuses.append(
            status(
                "NO_FINDINGS",
                "INFO",
                "no overflowing constant was read in both checked and unchecked contexts",
            )
        )

    has_error = any(str(item["severity"]) == "ERROR" for item in statuses)
    overall_status = "review" if findings else ("error" if has_error else "pass")
    return {
        "schema": "openwatch.findings.v1",
        "status": overall_status,
        "tool": TOOL_NAME,
        "primary_source": RELEASE_URL,
        "status_summary": {
            "highest_severity": highest_severity(statuses),
            "finding_count": len(findings),
            "files_scanned": len(sources),
            "constants_examined": constants_examined,
        },
        "statuses": statuses,
        "findings": findings,
        "errors": [str(item["message"]) for item in statuses if item["severity"] == "ERROR"],
    }


def print_human(report: Dict[str, object]) -> None:
    for item in report["statuses"]:  # type: ignore[index]
        extras = []
        for key, value in item.items():
            if key in ("status", "severity", "message"):
                continue
            extras.append(f"{key}={value}")
        suffix = f" {' '.join(extras)}" if extras else ""
        print(f"STATUS {item['severity']} {item['status']}: {item['message']}{suffix}")

    for finding in report["findings"]:  # type: ignore[index]
        print(
            "FINDING {severity} {status}: {file}:{line}:{column} "
            "constant={constant} type={declared_type} value={initializer_value}".format(
                **finding
            )
        )

    summary = report["status_summary"]  # type: ignore[index]
    print(
        "SUMMARY highest={highest_severity} findings={finding_count} "
        "files_scanned={files_scanned} constants_examined={constants_examined}".format(
            **summary
        )
    )


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Detect overflowing Solidity constants read in checked and unchecked contexts."
    )
    parser.add_argument("path", help="Solidity file or directory to scan")
    parser.add_argument("--human", action="store_true", help="print a human-readable report")
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="exit 1 when any HIGH or ERROR status is present",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    report = build_report(Path(args.path))

    if args.human:
        print_human(report)
    else:
        print(json.dumps(report, indent=2, sort_keys=True))

    severities = {str(item["severity"]) for item in report["statuses"]}  # type: ignore[index]
    if args.enforce and ("HIGH" in severities or "ERROR" in severities):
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
    sys.exit(main())
