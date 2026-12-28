#!/usr/bin/env python3
"""Read-only Solidity event/state divergence detector."""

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
from typing import Iterable


RULES = {
    "ESD-001": ("STATE_WRITE_WITHOUT_EMIT", "MEDIUM"),
    "ESD-002": ("PARTIAL_EMIT_PATH", "HIGH"),
    "ESD-003": ("EMIT_PARAMETER_MISMATCH", "LOW"),
    "ESD-004": ("EMIT_BEFORE_STATE_WRITE", "MEDIUM"),
}

ERROR_NO_SOLIDITY = "NO_SOLIDITY_FILES_FOUND"
ERROR_UNPARSEABLE = "FILE_UNPARSEABLE"
NO_FINDINGS = "NO_FINDINGS"

KEYWORDS = {
    "address",
    "after",
    "anonymous",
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
    "else",
    "emit",
    "enum",
    "error",
    "event",
    "external",
    "false",
    "fallback",
    "for",
    "function",
    "if",
    "immutable",
    "indexed",
    "int",
    "internal",
    "library",
    "mapping",
    "memory",
    "modifier",
    "payable",
    "private",
    "public",
    "pure",
    "receive",
    "return",
    "returns",
    "revert",
    "storage",
    "string",
    "struct",
    "this",
    "true",
    "uint",
    "view",
    "virtual",
    "while",
}

STATE_DECL_IGNORE = re.compile(
    r"^\s*(event|error|using|function|modifier|constructor|fallback|receive|struct|enum|import)\b"
)
CONTRACT_RE = re.compile(
    r"\b(?:abstract\s+contract|contract|interface|library)\s+([A-Za-z_]\w*)[^{;]*\{"
)
FUNCTION_RE = re.compile(r"\b(function|constructor|fallback|receive)\b")


@dataclass(frozen=True)
class StateWrite:
    var: str
    op: str
    expr: str
    start: int
    end: int
    line: int
    target: str = ""


@dataclass(frozen=True)
class EmitCall:
    event: str
    args: str
    arg_list: tuple[str, ...]
    start: int
    end: int
    line: int


@dataclass(frozen=True)
class FunctionInfo:
    name: str
    header: str
    body: str
    start: int
    body_start: int
    end: int
    line: int


def strip_comments_and_strings(source: str) -> str:
    out = list(source)
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n and source[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] != "\n":
                    out[i] = " "
                i += 1
            if i + 1 < n:
                out[i] = " "
                out[i + 1] = " "
                i += 2
            continue
        if ch in {'"', "'", "`"}:
            quote = ch
            out[i] = " "
            i += 1
            escaped = False
            while i < n:
                current = source[i]
                if current != "\n":
                    out[i] = " "
                if current == quote and not escaped:
                    i += 1
                    break
                escaped = current == "\\" and not escaped
                if current != "\\":
                    escaped = False
                i += 1
            continue
        i += 1
    return "".join(out)


def matching_forward(text: str, open_index: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for idx in range(open_index, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return -1


def is_balanced(text: str) -> bool:
    depth = 0
    for ch in text:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def line_index(source: str) -> list[int]:
    return [idx for idx, ch in enumerate(source) if ch == "\n"]


def line_for(newlines: list[int], idx: int) -> int:
    return bisect.bisect_right(newlines, idx) + 1


def split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    start = 0
    paren = bracket = brace = 0
    for idx, ch in enumerate(text):
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "," and paren == 0 and bracket == 0 and brace == 0:
            parts.append(text[start:idx].strip())
            start = idx + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def strip_initializer(declaration_part: str) -> str:
    paren = bracket = brace = 0
    for idx, ch in enumerate(declaration_part):
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "=" and paren == 0 and bracket == 0 and brace == 0:
            return declaration_part[:idx]
    return declaration_part


def extract_state_names(segment: str) -> set[str]:
    segment = segment.strip()
    if not segment or STATE_DECL_IGNORE.match(segment):
        return set()
    names: set[str] = set()
    for part in split_top_level_commas(segment):
        left = strip_initializer(part).strip()
        match = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*$", left)
        if match:
            name = match.group(1)
            if name not in KEYWORDS:
                names.add(name)
    return names


def extract_state_variables(clean: str) -> set[str]:
    state_vars: set[str] = set()
    for match in CONTRACT_RE.finditer(clean):
        open_idx = match.end() - 1
        close_idx = matching_forward(clean, open_idx, "{", "}")
        if close_idx == -1:
            continue
        body = clean[open_idx + 1 : close_idx]
        start = 0
        idx = 0
        while idx < len(body):
            ch = body[idx]
            if ch == "{":
                close = matching_forward(body, idx, "{", "}")
                if close == -1:
                    break
                start = close + 1
                idx = close + 1
                continue
            if ch == ";":
                state_vars.update(extract_state_names(body[start:idx]))
                start = idx + 1
            idx += 1
    return state_vars


def extract_functions(clean: str, newlines: list[int]) -> tuple[list[FunctionInfo], bool]:
    functions: list[FunctionInfo] = []
    parse_ok = True
    for match in FUNCTION_RE.finditer(clean):
        start = match.start()
        brace = clean.find("{", match.end())
        semi = clean.find(";", match.end())
        if brace == -1:
            continue
        if semi != -1 and semi < brace:
            continue
        header = clean[start:brace]
        if "(" not in header or ")" not in header:
            continue
        end = matching_forward(clean, brace, "{", "}")
        if end == -1:
            parse_ok = False
            continue
        kind = match.group(1)
        if kind == "function":
            name_match = re.search(r"\bfunction\s+([A-Za-z_]\w*)", header)
            name = name_match.group(1) if name_match else "<anonymous-function>"
        else:
            name = kind
        functions.append(
            FunctionInfo(
                name=name,
                header=header,
                body=clean[brace + 1 : end],
                start=start,
                body_start=brace + 1,
                end=end,
                line=line_for(newlines, start),
            )
        )
    return functions, parse_ok


def find_statement_end(text: str, start: int) -> int:
    paren = bracket = brace = 0
    for idx in range(start, len(text)):
        ch = text[idx]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == ";" and paren == 0 and bracket == 0 and brace == 0:
            return idx
    return len(text)


def state_access_pattern(var: str) -> str:
    return rf"(?:this\s*\.\s*)?{re.escape(var)}\s*(?:\[[^\]]+\]\s*)*"


def find_state_writes(body: str, state_vars: Iterable[str], base: int, newlines: list[int]) -> list[StateWrite]:
    writes: list[StateWrite] = []
    seen: set[tuple[str, int, str]] = set()
    for var in sorted(state_vars):
        access = state_access_pattern(var)
        assign_re = re.compile(
            rf"(?<![\w$])(?P<target>{access})\s*(?P<op><<=|>>=|\+=|-=|\*=|/=|%=|\|=|&=|\^=|=(?!=|>)|\+\+|--)"
        )
        prefix_re = re.compile(rf"(?P<op>\+\+|--)\s*(?P<target>{access})")
        delete_re = re.compile(rf"\bdelete\s+(?P<target>{access})")
        push_re = re.compile(rf"(?<![\w$])(?P<target>{access})\s*\.\s*(?P<op>push|pop)\s*\(")
        for match in assign_re.finditer(body):
            op = match.group("op")
            target = match.group("target").strip()
            if op in {"++", "--"}:
                end = match.end()
                expr = var
            else:
                stmt_end = find_statement_end(body, match.end())
                end = stmt_end + 1 if stmt_end < len(body) else stmt_end
                expr = body[match.end() : stmt_end].strip()
            key = (var, match.start(), op)
            if key not in seen:
                seen.add(key)
                writes.append(
                    StateWrite(var, op, expr, match.start(), end, line_for(newlines, base + match.start()), target)
                )
        for match in prefix_re.finditer(body):
            key = (var, match.start(), match.group("op"))
            if key not in seen:
                seen.add(key)
                writes.append(
                    StateWrite(
                        var,
                        match.group("op"),
                        var,
                        match.start(),
                        match.end(),
                        line_for(newlines, base + match.start()),
                        match.group("target").strip(),
                    )
                )
        for match in delete_re.finditer(body):
            key = (var, match.start(), "delete")
            if key not in seen:
                seen.add(key)
                writes.append(
                    StateWrite(
                        var,
                        "delete",
                        "",
                        match.start(),
                        match.end(),
                        line_for(newlines, base + match.start()),
                        match.group("target").strip(),
                    )
                )
        for match in push_re.finditer(body):
            paren = body.find("(", match.start())
            close = matching_forward(body, paren, "(", ")") if paren != -1 else -1
            expr = body[paren + 1 : close].strip() if close != -1 and match.group("op") == "push" else ""
            end = close + 1 if close != -1 else match.end()
            key = (var, match.start(), match.group("op"))
            if key not in seen:
                seen.add(key)
                writes.append(
                    StateWrite(
                        var,
                        match.group("op"),
                        expr,
                        match.start(),
                        end,
                        line_for(newlines, base + match.start()),
                        match.group("target").strip(),
                    )
                )
    return sorted(writes, key=lambda item: item.start)


def extract_emit_calls(body: str, base: int, newlines: list[int]) -> list[EmitCall]:
    emits: list[EmitCall] = []
    emit_re = re.compile(r"\bemit\s+([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)?)\s*\(")
    for match in emit_re.finditer(body):
        paren = body.find("(", match.start())
        if paren == -1:
            continue
        close = matching_forward(body, paren, "(", ")")
        if close == -1:
            continue
        stmt_end = find_statement_end(body, close + 1)
        args = body[paren + 1 : close].strip()
        emits.append(
            EmitCall(
                event=re.sub(r"\s+", "", match.group(1)),
                args=args,
                arg_list=tuple(split_top_level_commas(args)),
                start=match.start(),
                end=stmt_end + 1 if stmt_end < len(body) else stmt_end,
                line=line_for(newlines, base + match.start()),
            )
        )
    return emits


def normalize_expr(expr: str) -> str:
    return re.sub(r"\s+", "", expr or "")


def identifiers(expr: str) -> set[str]:
    return {item for item in re.findall(r"\b[A-Za-z_]\w*\b", expr or "") if item not in KEYWORDS}


def simple_rhs_identifier(expr: str) -> str:
    expr = (expr or "").strip()
    match = re.fullmatch(r"(?:this\s*\.\s*)?([A-Za-z_]\w*)(?:\s*\[[^\]]+\]\s*)*", expr)
    return match.group(1) if match else ""


def bracket_expressions(expr: str) -> tuple[str, ...]:
    keys: list[str] = []
    idx = 0
    while idx < len(expr):
        if expr[idx] != "[":
            idx += 1
            continue
        close = matching_forward(expr, idx, "[", "]")
        if close == -1:
            break
        key = expr[idx + 1 : close].strip()
        if key:
            keys.append(key)
        idx = close + 1
    return tuple(keys)


def top_level_add_sub(expr: str) -> tuple[str, str, str] | None:
    paren = bracket = brace = 0
    for idx, ch in enumerate(expr):
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch in {"+", "-"} and paren == 0 and bracket == 0 and brace == 0:
            left = expr[:idx].strip()
            right = expr[idx + 1 :].strip()
            if left and right:
                return left, ch, right
    return None


def mapping_correspondence_exprs(write: StateWrite) -> set[str]:
    if not write.target or "[" not in write.target:
        return set()
    delta = ""
    if write.op in {"+=", "-="} and write.expr:
        delta = write.expr
    elif write.op == "=":
        binary = top_level_add_sub(write.expr)
        if binary:
            left, _op, right = binary
            if normalize_expr(left) == normalize_expr(write.target):
                delta = right
    if not delta:
        return set()
    correspondences = set(bracket_expressions(write.target))
    correspondences.add(delta)
    return {expr for expr in correspondences if expr}


def emit_corresponds_to_write(emit: EmitCall, write: StateWrite) -> bool:
    arg_ids = set().union(*(identifiers(arg) for arg in emit.arg_list)) if emit.arg_list else set()
    if write.var in arg_ids:
        return True
    normalized_args = {normalize_expr(arg) for arg in emit.arg_list}
    normalized_expr = normalize_expr(write.expr)
    if normalized_expr and normalized_expr in normalized_args:
        return True
    mapping_exprs = {normalize_expr(expr) for expr in mapping_correspondence_exprs(write)}
    if mapping_exprs.intersection(normalized_args):
        return True
    simple = simple_rhs_identifier(write.expr)
    return bool(simple and simple in arg_ids)


def pre_value_aliases(body: str, state_var: str, upto: int) -> set[str]:
    before = body[:upto]
    aliases: set[str] = set()
    access = state_access_pattern(state_var)
    declaration = re.compile(rf"\b(?:[A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s+(?P<name>[A-Za-z_]\w*)\s*=\s*{access}\b")
    assignment = re.compile(rf"(?<![\w$])(?P<name>[A-Za-z_]\w*)\s*=\s*{access}\b")
    for regex in (declaration, assignment):
        for match in regex.finditer(before):
            name = match.group("name")
            if name != state_var and name not in KEYWORDS:
                aliases.add(name)
    return aliases


def lexical_block_stack(text: str, pos: int) -> tuple[int, ...]:
    stack: list[int] = []
    for idx, ch in enumerate(text[:pos]):
        if ch == "{":
            stack.append(idx)
        elif ch == "}" and stack:
            stack.pop()
    return tuple(stack)


def same_lexical_block(text: str, left: int, right: int) -> bool:
    return lexical_block_stack(text, left) == lexical_block_stack(text, right)


def parse_branch(body: str, start: int) -> tuple[str, int, int] | None:
    idx = start
    while idx < len(body) and body[idx].isspace():
        idx += 1
    if idx >= len(body):
        return None
    if body[idx] == "{":
        close = matching_forward(body, idx, "{", "}")
        if close == -1:
            return None
        return body[idx + 1 : close], idx, close + 1
    end = find_statement_end(body, idx)
    return body[idx : end + 1], idx, end + 1


def extract_branch_groups(body: str) -> list[list[tuple[str, int, int]]]:
    groups: list[list[tuple[str, int, int]]] = []
    for match in re.finditer(r"\bif\s*\(", body):
        paren = body.find("(", match.start())
        close = matching_forward(body, paren, "(", ")") if paren != -1 else -1
        if close == -1:
            continue
        then_branch = parse_branch(body, close + 1)
        if not then_branch:
            continue
        branches = [then_branch]
        after_then = then_branch[2]
        while after_then < len(body) and body[after_then].isspace():
            after_then += 1
        if re.match(r"else\b", body[after_then:]):
            else_start = after_then + len("else")
            else_branch = parse_branch(body, else_start)
            if else_branch:
                branches.append(else_branch)
        if len(branches) > 1:
            groups.append(branches)
    return groups


def status_entry(status: str, severity: str, count: int) -> dict[str, object]:
    return {"status": status, "severity": severity, "count": count}


def finding(rule_id: str, file_path: Path, function: FunctionInfo, line: int, detail: str) -> dict[str, object]:
    name, severity = RULES[rule_id]
    return {
        "rule_id": rule_id,
        "status": f"{rule_id} {name}",
        "name": name,
        "severity": severity,
        "file": str(file_path),
        "line": line,
        "function": function.name,
        "detail": detail,
    }


def analyze_function(
    file_path: Path,
    function: FunctionInfo,
    state_vars: set[str],
    newlines: list[int],
) -> tuple[int, list[dict[str, object]]]:
    if re.search(r"\b(view|pure)\b", function.header):
        return 0, []
    writes = find_state_writes(function.body, state_vars, function.body_start, newlines)
    if not writes:
        return 0, []
    emits = extract_emit_calls(function.body, function.body_start, newlines)
    findings: list[dict[str, object]] = []
    if not emits:
        findings.append(
            finding(
                "ESD-001",
                file_path,
                function,
                writes[0].line,
                f"`{function.name}` writes state variable `{writes[0].var}` but contains no emit.",
            )
        )
        return 1, findings

    for group in extract_branch_groups(function.body):
        branch_summaries = []
        for branch_text, branch_start, _branch_end in group:
            branch_writes = find_state_writes(branch_text, state_vars, function.body_start + branch_start, newlines)
            branch_emits = extract_emit_calls(branch_text, function.body_start + branch_start, newlines)
            branch_summaries.append((branch_start, branch_writes, branch_emits))
        if any(summary[2] for summary in branch_summaries) and any(
            summary[1] and not summary[2] for summary in branch_summaries
        ):
            no_emit = next(summary for summary in branch_summaries if summary[1] and not summary[2])
            findings.append(
                finding(
                    "ESD-002",
                    file_path,
                    function,
                    no_emit[1][0].line,
                    f"`{function.name}` has a state-writing branch for `{no_emit[1][0].var}` with no emit while a sibling branch emits.",
                )
            )
            break

    mismatch_variables: set[str] = set()
    mismatch_lines: list[int] = []
    mismatch_reasons: list[str] = []
    for write in writes:
        prior_emits = [
            emit
            for emit in emits
            if emit.start < write.start
            and same_lexical_block(function.body, emit.start, write.start)
            and emit_corresponds_to_write(emit, write)
        ]
        if prior_emits:
            findings.append(
                finding(
                    "ESD-004",
                    file_path,
                    function,
                    prior_emits[0].line,
                    f"`{prior_emits[0].event}` is emitted before `{write.var}` is written.",
                )
            )
        later_emits = [emit for emit in emits if emit.start >= write.end]
        aliases = pre_value_aliases(function.body, write.var, write.start)
        for emit in later_emits:
            arg_ids = identifiers(emit.args)
            emitted_aliases = sorted(alias for alias in aliases if alias in arg_ids)
            if emitted_aliases:
                mismatch_variables.add(write.var)
                mismatch_lines.append(emit.line)
                mismatch_reasons.append(
                    f"`{emit.event}` emits pre-assignment alias `{emitted_aliases[0]}` for `{write.var}`."
                )
                break
        else:
            if later_emits and not any(emit_corresponds_to_write(emit, write) for emit in later_emits):
                mismatch_variables.add(write.var)
                mismatch_lines.append(later_emits[0].line)
                mismatch_reasons.append(
                    f"No later emit argument corresponds to `{write.var}` or assigned value `{write.expr}`."
                )

    if mismatch_variables:
        variables = sorted(mismatch_variables)
        item = finding(
            "ESD-003",
            file_path,
            function,
            min(mismatch_lines),
            "Emit arguments do not describe the written variables "
            + ", ".join(f"`{name}`" for name in variables)
            + ". "
            + " ".join(dict.fromkeys(mismatch_reasons)),
        )
        item["variables"] = variables
        findings.append(item)

    return 1, dedupe_findings(findings)


def dedupe_findings(findings: list[dict[str, object]]) -> list[dict[str, object]]:
    deduped: list[dict[str, object]] = []
    seen: set[tuple[object, ...]] = set()
    for item in findings:
        key = (item.get("rule_id"), item.get("file"), item.get("line"), item.get("function"), item.get("detail"))
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def scan_file(file_path: Path) -> tuple[int, list[dict[str, object]], list[dict[str, object]]]:
    try:
        source = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return 0, [], [file_error(file_path, str(exc))]
    clean = strip_comments_and_strings(source)
    if not is_balanced(clean):
        return 0, [], [file_error(file_path, "unbalanced braces")]
    newlines = line_index(clean)
    state_vars = extract_state_variables(clean)
    functions, parse_ok = extract_functions(clean, newlines)
    if not parse_ok:
        return 0, [], [file_error(file_path, "could not match function body braces")]
    candidate_count = 0
    findings: list[dict[str, object]] = []
    for function in functions:
        candidates, function_findings = analyze_function(file_path, function, state_vars, newlines)
        candidate_count += candidates
        findings.extend(function_findings)
    return candidate_count, dedupe_findings(findings), []


def file_error(file_path: Path, detail: str) -> dict[str, object]:
    return {
        "status": ERROR_UNPARSEABLE,
        "severity": "ERROR",
        "file": str(file_path),
        "line": None,
        "detail": detail,
    }


def solidity_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path.resolve()] if path.suffix == ".sol" else []
    if path.is_dir():
        return sorted(item.resolve() for item in path.rglob("*.sol") if item.is_file())
    return []


def coverage_note(file_count: int, candidate_count: int) -> str:
    return (
        f"Examined {file_count} Solidity file(s) and {candidate_count} candidate non-view/non-pure state-writing function(s). "
        "Covered EventSpec classes: state-event mismatch; event parameter mismatch. "
        "Not covered: event collision (requires a topic-hash corpus across many contracts); "
        "unauthorized event emission (requires cross-contract emitter/authorization analysis); "
        "event emission mismatch in its full corpus-differential form (requires inferred per-event specifications)."
    )


def summarize(files: list[Path], candidate_count: int, findings: list[dict[str, object]], errors: list[dict[str, object]]) -> dict[str, object]:
    status_counts: dict[tuple[str, str], int] = {}
    for item in findings:
        key = (str(item["status"]), str(item["severity"]))
        status_counts[key] = status_counts.get(key, 0) + 1
    for item in errors:
        key = (str(item["status"]), str(item["severity"]))
        status_counts[key] = status_counts.get(key, 0) + 1
    if not findings and not errors and files:
        status_counts[(NO_FINDINGS, "INFO")] = 1
    statuses = [status_entry(status, severity, count) for (status, severity), count in sorted(status_counts.items())]
    return {
        "solidity_files_scanned": len(files),
        "candidate_functions_examined": candidate_count,
        "findings_count": len(findings),
        "error_count": len(errors),
        "statuses": statuses,
    }


def build_report(path: Path) -> tuple[dict[str, object], bool]:
    files = solidity_files(path)
    findings: list[dict[str, object]] = []
    errors: list[dict[str, object]] = []
    candidate_count = 0
    if not files:
        errors.append(
            {
                "status": ERROR_NO_SOLIDITY,
                "severity": "ERROR",
                "file": str(path.resolve()),
                "line": None,
                "detail": "No *.sol files were found; this is not a clean scan.",
            }
        )
    for file_path in files:
        candidates, file_findings, file_errors = scan_file(file_path)
        candidate_count += candidates
        findings.extend(file_findings)
        errors.extend(file_errors)
    summary = summarize(files, candidate_count, dedupe_findings(findings), errors)
    status = "ERRORS_PRESENT" if errors else ("FINDINGS_PRESENT" if findings else NO_FINDINGS)
    report = {
        "schema": "openwatch.findings.v1",
        "status": status,
        "tool": "event-state-divergence-audit",
        "coverage_note": coverage_note(len(files), candidate_count),
        "summary": summary,
        "findings": dedupe_findings(findings),
        "errors": errors,
    }
    has_high_or_error = bool(errors) or any(item.get("severity") == "HIGH" for item in findings)
    return report, has_high_or_error


def human_summary_block(report: dict[str, object]) -> str:
    summary = report["summary"]
    lines = [
        "SUMMARY",
        f"solidity_files_scanned: {summary['solidity_files_scanned']}",
        f"candidate_functions_examined: {summary['candidate_functions_examined']}",
        f"findings_count: {summary['findings_count']}",
        f"error_count: {summary['error_count']}",
        "statuses:",
    ]
    statuses = summary["statuses"]
    if statuses:
        for status in statuses:
            lines.append(f"- {status['status']} [{status['severity']}]: {status['count']}")
    else:
        lines.append("- none: 0")
    return "\n".join(lines)


def print_human(report: dict[str, object]) -> None:
    block = human_summary_block(report)
    print(block)
    print()
    print("COVERAGE")
    print(report["coverage_note"])
    print()
    if report["errors"]:
        print("ERRORS")
        for item in report["errors"]:
            print(f"- {item['status']} [{item['severity']}] {item['file']}: {item['detail']}")
        print()
    if report["findings"]:
        print("FINDINGS")
        for item in report["findings"]:
            print(
                f"- {item['status']} [{item['severity']}] {item['file']}:{item['line']} "
                f"{item['function']}: {item['detail']}"
            )
        print()
    elif not report["errors"]:
        print("FINDINGS")
        print(f"- {NO_FINDINGS}: no covered event/state divergence patterns were found.")
        print()
    print(block)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Read-only Solidity event/state divergence detector.")
    parser.add_argument("path", help="Solidity file or directory to scan")
    parser.add_argument("--json", action="store_true", help="accepted as a no-op for compatibility")
    parser.add_argument("--human", action="store_true", help="print the text report")
    parser.add_argument("--enforce", action="store_true", help="exit 1 on HIGH findings or ERROR statuses")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    target = Path(args.path).resolve()
    report, has_high_or_error = build_report(target)
    report = display_paths(report, target, args.path)
    if args.human:
        print_human(report)
    else:
        print(json.dumps(report, indent=2, sort_keys=True))
    has_error = bool(report["errors"])
    if has_error:
        return 1
    if args.enforce and has_high_or_error:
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
