#!/usr/bin/env python3
"""Detect magnitude-dispatched polymorphic parameters in Solidity files.

The analyzer is intentionally stdlib-only, read-only, and local-only. It never
writes to scan targets and has no suppression or allowlist mechanism.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


SCHEMA = "openwatch.findings.v1"

RULES = {
    "MDP-001": {
        "name": "MAGNITUDE_DISPATCHED_PARAM",
        "severity": "HIGH",
    },
    "MDP-002": {
        "name": "DUAL_EFFECT_ID_BRANCH",
        "severity": "HIGH",
    },
    "MDP-003": {
        "name": "EXTERNALLY_REACHABLE_DISPATCH",
        "severity": "HIGH",
    },
}

INFO_STATUSES = {
    "FILES_SCANNED": "INFO",
    "NO_FINDINGS": "INFO",
}

ERROR_STATUSES = {
    "NO_SOLIDITY_FILES_FOUND": "ERROR",
    "UNPARSEABLE": "ERROR",
}

VISIBILITY = {"external", "public", "internal", "private"}
PARAM_QUALIFIERS = {
    "memory",
    "calldata",
    "storage",
    "payable",
    "indexed",
}
TYPE_WORDS = {
    "address",
    "bool",
    "bytes",
    "byte",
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
    "uint",
    "string",
}
TYPE_WORDS.update({f"uint{i}" for i in range(8, 257, 8)})
TYPE_WORDS.update({f"int{i}" for i in range(8, 257, 8)})

BOUND_HINTS = (
    "maxtotalsupply",
    "maxsupply",
    "totalids",
    "maxid",
    "tokenidcap",
    "threshold",
)

IDENT = r"[A-Za-z_$][A-Za-z0-9_$]*"
NUMBER_RE = re.compile(
    r"^\s*(?:0[xX][0-9A-Fa-f_]+|[0-9][0-9_]*(?:\.[0-9_]+)?(?:[eE][+-]?[0-9_]+)?)(?:\s+(?:wei|gwei|ether|seconds|minutes|hours|days|weeks|years))?\s*$"
)
COMPARE_RE = re.compile(
    rf"(?P<left>{IDENT}(?:\s*\([^()]*\))?|0[xX][0-9A-Fa-f_]+|[0-9][0-9_A-Za-z.]*(?:\s+(?:wei|gwei|ether|seconds|minutes|hours|days|weeks|years))?)"
    rf"\s*(?P<op><=|>=|<|>|==)\s*"
    rf"(?P<right>{IDENT}(?:\s*\([^()]*\))?|0[xX][0-9A-Fa-f_]+|[0-9][0-9_A-Za-z.]*(?:\s+(?:wei|gwei|ether|seconds|minutes|hours|days|weeks|years))?)"
)
WORD_RE = re.compile(IDENT)
FUNCTION_RE = re.compile(r"\bfunction\b\s*(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)?\s*\(")
LINE_COMMENT_RE = re.compile(r"^\s*// ?(.*)$")


@dataclass(frozen=True)
class Parameter:
    name: str
    type_text: str


@dataclass
class TextContext:
    path: str
    source_kind: str
    text: str
    line_map: Optional[List[int]] = None

    def line_for_offset(self, offset: int) -> int:
        line_index = self.text.count("\n", 0, offset)
        if self.line_map and line_index < len(self.line_map):
            return self.line_map[line_index]
        return line_index + 1


@dataclass
class FunctionContext:
    path: str
    source_kind: str
    name: str
    visibility: Optional[str]
    params: List[Parameter]
    body: str
    signature_tail: str
    start_line: int


@dataclass
class Branch:
    condition: str
    then_body: str
    else_body: str
    condition_offset: int


@dataclass
class Dispatch:
    function: FunctionContext
    branch: Branch
    parameter: str
    bound_expr: str
    comparison: str
    id_branch: str


@dataclass
class Record:
    status: str
    name: str
    severity: str
    path: Optional[str] = None
    line: Optional[int] = None
    function: Optional[str] = None
    parameter: Optional[str] = None
    source: Optional[str] = None
    message: Optional[str] = None
    evidence: Optional[str] = None

    def to_json(self) -> Dict[str, object]:
        out: Dict[str, object] = {
            "status": self.status,
            "name": self.name,
            "severity": self.severity,
        }
        for key in ("path", "line", "function", "parameter", "source", "message", "evidence"):
            value = getattr(self, key)
            if value is not None:
                out[key] = value
        return out


def normalize_identifier(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", value).lower()


def is_numeric_literal(expr: str) -> bool:
    return bool(NUMBER_RE.match(expr.strip()))


def is_bound_expr(expr: str) -> bool:
    expr = expr.strip()
    if is_numeric_literal(expr):
        return True
    names = WORD_RE.findall(expr)
    if not names:
        return False
    return any(any(hint in normalize_identifier(name) for hint in BOUND_HINTS) for name in names)


def strip_comments_and_strings(source: str) -> str:
    out: List[str] = []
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
            if ch in ("'", '"'):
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
                out.append(" ")
                out.append("\n" if source[i + 1] == "\n" else " ")
                i += 2
                continue
            if ch == quote:
                out.append(" ")
                i += 1
                state = "code"
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue
    return "".join(out)


def check_balanced_braces(text: str) -> Optional[str]:
    depth = 0
    for idx, ch in enumerate(text):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                line = text.count("\n", 0, idx) + 1
                return f"unmatched closing brace at line {line}"
    if depth != 0:
        return "unbalanced braces"
    return None


def split_top_level_commas(text: str) -> List[str]:
    parts: List[str] = []
    start = 0
    depth = 0
    for idx, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(text[start:idx].strip())
            start = idx + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def parse_parameters(param_text: str) -> List[Parameter]:
    params: List[Parameter] = []
    for raw in split_top_level_commas(param_text):
        tokens = WORD_RE.findall(raw)
        if len(tokens) < 2:
            continue
        candidate = tokens[-1]
        if candidate in PARAM_QUALIFIERS or candidate in TYPE_WORDS or candidate in VISIBILITY:
            continue
        type_tokens = tokens[:-1]
        while type_tokens and type_tokens[-1] in PARAM_QUALIFIERS:
            type_tokens.pop()
        params.append(Parameter(name=candidate, type_text=" ".join(type_tokens)))
    return params


def find_matching(text: str, start: int, open_ch: str, close_ch: str) -> int:
    if start >= len(text) or text[start] != open_ch:
        raise ValueError(f"expected {open_ch!r} at offset {start}")
    depth = 0
    for idx in range(start, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    raise ValueError(f"unmatched {open_ch!r} at offset {start}")


def find_signature_end(text: str, start: int) -> Tuple[str, int]:
    depth = 0
    idx = start
    while idx < len(text):
        ch = text[idx]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif depth == 0 and ch in "{;":
            return ch, idx
        idx += 1
    raise ValueError("function signature has no body or semicolon")


def extract_functions(context: TextContext) -> List[FunctionContext]:
    functions: List[FunctionContext] = []
    for match in FUNCTION_RE.finditer(context.text):
        name = match.group("name") or "<anonymous>"
        paren_start = context.text.find("(", match.end() - 1)
        if paren_start < 0:
            continue
        paren_end = find_matching(context.text, paren_start, "(", ")")
        params = parse_parameters(context.text[paren_start + 1 : paren_end])
        terminator, term_idx = find_signature_end(context.text, paren_end + 1)
        signature_tail = context.text[paren_end + 1 : term_idx]
        visibility = None
        for vis in VISIBILITY:
            if re.search(rf"\b{vis}\b", signature_tail):
                visibility = vis
                break
        if terminator == ";":
            continue
        body_end = find_matching(context.text, term_idx, "{", "}")
        functions.append(
            FunctionContext(
                path=context.path,
                source_kind=context.source_kind,
                name=name,
                visibility=visibility,
                params=params,
                body=context.text[term_idx + 1 : body_end],
                signature_tail=signature_tail,
                start_line=context.line_for_offset(match.start()),
            )
        )
    return functions


def skip_ws(text: str, idx: int) -> int:
    while idx < len(text) and text[idx].isspace():
        idx += 1
    return idx


def find_if_else_branches(body: str) -> List[Branch]:
    branches: List[Branch] = []
    for match in re.finditer(r"\bif\s*\(", body):
        paren_start = body.find("(", match.end() - 1)
        if paren_start < 0:
            continue
        try:
            paren_end = find_matching(body, paren_start, "(", ")")
        except ValueError:
            continue
        then_start = skip_ws(body, paren_end + 1)
        if then_start >= len(body) or body[then_start] != "{":
            continue
        try:
            then_end = find_matching(body, then_start, "{", "}")
        except ValueError:
            continue
        else_pos = skip_ws(body, then_end + 1)
        if not re.match(r"else\b", body[else_pos:]):
            continue
        after_else = skip_ws(body, else_pos + len("else"))
        if after_else >= len(body) or body[after_else] != "{":
            continue
        try:
            else_end = find_matching(body, after_else, "{", "}")
        except ValueError:
            continue
        branches.append(
            Branch(
                condition=body[paren_start + 1 : paren_end],
                then_body=body[then_start + 1 : then_end],
                else_body=body[after_else + 1 : else_end],
                condition_offset=match.start(),
            )
        )
    return branches


def expr_mentions_param(expr: str, param: str) -> bool:
    return bool(re.search(rf"\b{re.escape(param)}\b", expr))


def params_in_condition(condition: str, params: Sequence[Parameter]) -> List[str]:
    return [param.name for param in params if expr_mentions_param(condition, param.name)]


def classify_comparison(condition: str, params: Sequence[Parameter]) -> Optional[Tuple[str, str, str, str]]:
    own_params = params_in_condition(condition, params)
    if len(own_params) != 1:
        return None
    parameter = own_params[0]
    for comp in COMPARE_RE.finditer(condition):
        left = comp.group("left").strip()
        op = comp.group("op")
        right = comp.group("right").strip()
        left_has_param = expr_mentions_param(left, parameter)
        right_has_param = expr_mentions_param(right, parameter)
        if left_has_param == right_has_param:
            continue
        if left_has_param and is_bound_expr(right):
            return parameter, right, op, "param_left"
        if right_has_param and is_bound_expr(left):
            return parameter, left, op, "param_right"
    return None


def has_transfer_mint_burn_call(text: str) -> bool:
    call_re = re.compile(rf"\b(?:{IDENT}\s*\.\s*)?({IDENT})\s*\(")
    for call in call_re.finditer(text):
        name = call.group(1).lower()
        if any(token in name for token in ("transfer", "mint", "burn")):
            return True
    return False


def has_balance_write(text: str) -> bool:
    return bool(
        re.search(
            r"\b_?(?:balances?|balanceOf)\s*\[[^\]]+\]\s*(?:=|\+=|-=|\+\+|--)",
            text,
        )
    )


def has_value_moving_effect(text: str, comment_mode: bool) -> bool:
    if has_transfer_mint_burn_call(text) or has_balance_write(text):
        return True
    if comment_mode:
        return bool(re.search(r"\b(?:transfer|mint|burn|balance\s+write)\b", text, re.I))
    return False


def call_arguments(text: str, call_start: int) -> str:
    paren = text.find("(", call_start)
    if paren < 0:
        return ""
    try:
        end = find_matching(text, paren, "(", ")")
    except ValueError:
        return ""
    return text[paren + 1 : end]


def has_erc20_value_move(text: str, comment_mode: bool) -> bool:
    lowered = text.lower()
    if "erc20" in lowered:
        return True
    if has_balance_write(text):
        return True
    for call in re.finditer(rf"\b(?:{IDENT}\s*\.\s*)?({IDENT})\s*\(", text):
        name = call.group(1).lower()
        if "erc721" in name or "ownerof" in name:
            continue
        if any(token in name for token in ("transfer", "mint", "burn")):
            args = call_arguments(text, call.start())
            if re.search(r"\b(?:amount|value|units|unit|wad|balance|supply|erc20)\b", args, re.I):
                return True
            if name in {"transfer", "transferfrom", "safetransfer", "_transfer"}:
                return True
    if comment_mode:
        return bool(re.search(r"\b(?:erc[- ]?20|value|amount|units?|full\s+1e18)\b", text, re.I))
    return False


def has_erc721_id_move(text: str, comment_mode: bool) -> bool:
    lowered = text.lower()
    if "erc721" in lowered or "nft" in lowered:
        return True
    if re.search(r"\b_?(?:owners?|ownerOf)\s*\[[^\]]+\]\s*(?:=|\+=|-=)", text):
        return True
    for call in re.finditer(rf"\b(?:{IDENT}\s*\.\s*)?({IDENT})\s*\(", text):
        name = call.group(1).lower()
        if "erc20" in name:
            continue
        if any(token in name for token in ("transfer", "mint", "burn", "ownerof")):
            args = call_arguments(text, call.start())
            if re.search(r"\b(?:id|tokenid|nft|erc721)\b", args, re.I):
                return True
            if any(token in name for token in ("erc721", "nft", "ownerof")):
                return True
    if comment_mode:
        return bool(re.search(r"\b(?:erc[- ]?721|nft|token\s*id|#\s*id|id-path)\b", text, re.I))
    return False


def selected_id_branch(op: str, side: str) -> str:
    if side == "param_left":
        if op in ("<", "<=", "=="):
            return "then"
        return "else"
    if op in (">", ">=", "=="):
        return "then"
    return "else"


def analyze_function(function: FunctionContext) -> List[Dispatch]:
    comment_mode = function.source_kind == "comment-source"
    dispatches: List[Dispatch] = []
    for branch in find_if_else_branches(function.body):
        comparison = classify_comparison(branch.condition, function.params)
        if not comparison:
            continue
        parameter, bound_expr, op, side = comparison
        then_effect = has_value_moving_effect(branch.then_body, comment_mode)
        else_effect = has_value_moving_effect(branch.else_body, comment_mode)
        if not (then_effect and else_effect):
            continue
        dispatches.append(
            Dispatch(
                function=function,
                branch=branch,
                parameter=parameter,
                bound_expr=bound_expr,
                comparison=op,
                id_branch=selected_id_branch(op, side),
            )
        )
    return dispatches


def build_code_context(path: str, source: str) -> TextContext:
    return TextContext(path=path, source_kind="code", text=strip_comments_and_strings(source))


def build_comment_context(path: str, source: str) -> TextContext:
    out_lines: List[str] = []
    line_map: List[int] = []
    for line_no, line in enumerate(source.splitlines(), start=1):
        match = LINE_COMMENT_RE.match(line)
        if match:
            out_lines.append(match.group(1))
        else:
            out_lines.append("")
        line_map.append(line_no)
    comment_text = "\n".join(out_lines)
    return TextContext(
        path=path,
        source_kind="comment-source",
        text=strip_comments_and_strings(comment_text),
        line_map=line_map,
    )


def record_rule(rule_id: str, dispatch: Dispatch, message: str, evidence: str) -> Record:
    meta = RULES[rule_id]
    return Record(
        status=rule_id,
        name=meta["name"],
        severity=meta["severity"],
        path=dispatch.function.path,
        line=dispatch.function.start_line,
        function=dispatch.function.name,
        parameter=dispatch.parameter,
        source=dispatch.function.source_kind,
        message=message,
        evidence=evidence,
    )


def analyze_path(path: str) -> Tuple[int, List[Record], List[Record]]:
    records: List[Record] = []
    errors: List[Record] = []
    files = list(iter_solidity_files(path))
    for sol_path in files:
        try:
            with open(sol_path, "r", encoding="utf-8", errors="replace") as handle:
                source = handle.read()
        except OSError as exc:
            errors.append(
                Record(
                    status="UNPARSEABLE",
                    name="UNPARSEABLE",
                    severity="ERROR",
                    path=sol_path,
                    message=f"could not read file: {exc}",
                )
            )
            continue

        code_context = build_code_context(sol_path, source)
        balance_error = check_balanced_braces(code_context.text)
        if balance_error:
            errors.append(
                Record(
                    status="UNPARSEABLE",
                    name="UNPARSEABLE",
                    severity="ERROR",
                    path=sol_path,
                    message=balance_error,
                )
            )
            continue

        for context in (code_context, build_comment_context(sol_path, source)):
            try:
                functions = extract_functions(context)
            except ValueError as exc:
                if context.source_kind == "code":
                    errors.append(
                        Record(
                            status="UNPARSEABLE",
                            name="UNPARSEABLE",
                            severity="ERROR",
                            path=sol_path,
                            message=str(exc),
                        )
                    )
                continue
            for function in functions:
                for dispatch in analyze_function(function):
                    records.append(
                        record_rule(
                            "MDP-001",
                            dispatch,
                            "one function parameter is semantically dispatched by magnitude and both branches move value",
                            f"{dispatch.parameter} {dispatch.comparison} {dispatch.bound_expr}",
                        )
                    )
                    id_body = dispatch.branch.then_body if dispatch.id_branch == "then" else dispatch.branch.else_body
                    comment_mode = dispatch.function.source_kind == "comment-source"
                    if has_erc20_value_move(id_body, comment_mode) and has_erc721_id_move(id_body, comment_mode):
                        records.append(
                            record_rule(
                                "MDP-002",
                                dispatch,
                                "the magnitude-selected id branch performs both ERC20-style and ERC721-style movement",
                                f"id_branch={dispatch.id_branch}",
                            )
                        )
                    if dispatch.function.visibility in {"external", "public"}:
                        records.append(
                            record_rule(
                                "MDP-003",
                                dispatch,
                                "the dispatching function is externally reachable and caller-controlled",
                                f"visibility={dispatch.function.visibility}",
                            )
                        )

    return len(files), dedupe_records(records), errors


def dedupe_records(records: List[Record]) -> List[Record]:
    seen = set()
    unique: List[Record] = []
    for record in records:
        key = (
            record.status,
            record.path,
            record.line,
            record.function,
            record.parameter,
            record.source,
            record.evidence,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(record)
    return unique


def iter_solidity_files(path: str) -> Iterable[str]:
    abs_path = os.path.abspath(path)
    if os.path.isfile(abs_path):
        if abs_path.endswith(".sol"):
            yield abs_path
        return
    if not os.path.isdir(abs_path):
        return
    for root, dirs, files in os.walk(abs_path):
        dirs.sort()
        for filename in sorted(files):
            if filename.endswith(".sol"):
                yield os.path.join(root, filename)


def status_full_name(record: Record) -> str:
    if record.status.startswith("MDP-"):
        return f"{record.status} {record.name}"
    return record.status


def build_summary(files_scanned: int, findings: List[Record], errors: List[Record]) -> Dict[str, object]:
    status_counts: Dict[str, int] = {}
    severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "ERROR": 0, "INFO": 0}
    statuses: List[Dict[str, object]] = []

    def add_status(name: str, severity: str, count: int) -> None:
        if count <= 0:
            return
        status_counts[name] = status_counts.get(name, 0) + count
        if severity in severity_counts:
            severity_counts[severity] += count

    if files_scanned:
        add_status("FILES_SCANNED", "INFO", files_scanned)
    else:
        add_status("NO_SOLIDITY_FILES_FOUND", "ERROR", 1)

    for error in errors:
        add_status(status_full_name(error), error.severity, 1)
    for finding in findings:
        add_status(status_full_name(finding), finding.severity, 1)

    if files_scanned and not findings and not errors:
        add_status("NO_FINDINGS", "INFO", 1)

    for name in sorted(status_counts):
        if name in INFO_STATUSES:
            severity = INFO_STATUSES[name]
        elif name in ERROR_STATUSES:
            severity = ERROR_STATUSES[name]
        elif name.startswith("MDP-"):
            rule_id = name.split(" ", 1)[0]
            severity = RULES.get(rule_id, {}).get("severity", "UNKNOWN")
        else:
            severity = "UNKNOWN"
        statuses.append({"status": name, "severity": severity, "count": status_counts[name]})

    return {
        "schema": SCHEMA,
        "files_scanned": files_scanned,
        "finding_count": len(findings),
        "error_count": len(errors) + (0 if files_scanned else 1),
        "high_count": sum(1 for record in findings if record.severity == "HIGH"),
        "medium_count": sum(1 for record in findings if record.severity == "MEDIUM"),
        "statuses": statuses,
    }


def summary_block(summary: Dict[str, object]) -> str:
    payload = json.dumps(summary, sort_keys=True, separators=(",", ":"))
    return f"MDP_SUMMARY_BEGIN\n{payload}\nMDP_SUMMARY_END"


def emit_status_lines(summary: Dict[str, object]) -> None:
    for status in summary["statuses"]:  # type: ignore[index]
        print(
            f"STATUS {status['status']} {status['severity']} count={status['count']}"  # type: ignore[index]
        )


def emit_human(records: List[Record], errors: List[Record]) -> None:
    for error in errors:
        location = error.path or "<unknown>"
        if error.line:
            location = f"{location}:{error.line}"
        print(f"ERROR {error.status} {location} {error.message or ''}".rstrip())
    for record in records:
        location = record.path or "<unknown>"
        if record.line:
            location = f"{location}:{record.line}"
        print(
            "FINDING "
            f"{record.status} {record.name} {record.severity} "
            f"{location} function={record.function or '<unknown>'} "
            f"parameter={record.parameter or '<unknown>'} source={record.source or '<unknown>'} "
            f"evidence={record.evidence or ''}"
        )
        if record.message:
            print(f"  {record.message}")


def emit_records_json(records: List[Record], errors: List[Record]) -> None:
    payload = [record.to_json() for record in errors + records]
    print("MDP_RECORDS_BEGIN")
    print(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    print("MDP_RECORDS_END")


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Detect magnitude-dispatched polymorphic parameters in Solidity files."
    )
    parser.add_argument("path", help="Solidity file or directory to scan")
    parser.add_argument("--human", action="store_true", help="print human-readable findings")
    parser.add_argument("--enforce", action="store_true", help="exit 1 when HIGH or ERROR statuses are present")
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    files_scanned, findings, errors = analyze_path(args.path)
    summary = build_summary(files_scanned, findings, errors)
    has_error = summary["error_count"] > 0
    report = {
        "schema": SCHEMA,
        "status": "error" if has_error else ("review" if findings else "pass"),
        "summary": summary,
        "findings": [record.to_json() for record in findings],
        "errors": [record.to_json() for record in errors],
    }
    if args.human:
        block = summary_block(summary)
        print(block)
        emit_status_lines(summary)
        emit_records_json(findings, errors)
        emit_human(findings, errors)
        print(block)
    else:
        print(json.dumps(report, indent=2, sort_keys=True))

    has_high = any(record.severity == "HIGH" for record in findings)
    if args.enforce and (has_high or has_error):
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
    raise SystemExit(main(sys.argv[1:]))
