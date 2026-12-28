#!/usr/bin/env python3
"""Read-only Solidity detector for quorum over candidate-set bugs."""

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
from typing import Iterable


SCHEMA = "openwatch.findings.v1"
DETECTOR = "quorum-over-candidate-set-not-verified-set-audit"
VULN_CLASS = "QUORUM_MEASURES_CANDIDATE_SET"

COMPARISON_OP_RE = re.compile(r"(?<![<>=!])(?:>=|<=|==|!=|>|<)(?![<>=])")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
LOCAL_INT_RE = re.compile(
    r"\b(?:uint|uint8|uint16|uint32|uint64|uint128|uint160|uint256|int|int8|int16|int32|int64|int128|int256)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
THRESHOLD_WORD_RE = re.compile(
    r"\b(?:[A-Za-z_][A-Za-z0-9_]*)?(?:threshold|quorum|minsigners|minconfirmations|requiredsignatures|required)(?:[A-Za-z0-9_]*)?\b",
    re.IGNORECASE,
)
STATE_COUNT_HINT_RE = re.compile(r"(committee|total|count|validator|signer|member)", re.IGNORECASE)
RECOVERY_RE = re.compile(
    r"\b(?:ecrecover\s*\(|ECDSA\s*\.\s*(?:recover|tryRecover)\s*\(|SignatureChecker\s*\.\s*[A-Za-z_][A-Za-z0-9_]*\s*\(|BLS\s*\.\s*[A-Za-z_][A-Za-z0-9_]*\s*\()"
)
ARRAY_DECL_RE = re.compile(
    r"\b(?:[A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)?|uint(?:\d+)?|int(?:\d+)?|address|bytes(?:\d+)?|bool|string)\s*(?:\[[^\]]*\]\s*)+(?:(?:public|private|internal|external|constant|immutable)\s+)*([A-Za-z_][A-Za-z0-9_]*)\b"
)
STATE_VAR_RE = re.compile(
    r"\b(?:uint(?:\d+)?|int(?:\d+)?|address|bytes(?:\d+)?|bool)\s+(?:(?:public|private|internal|external|constant|immutable)\s+)*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;)"
)


@dataclass
class FunctionInfo:
    name: str
    params: str
    body: str
    signature_start: int
    body_start: int
    body_end: int
    array_params: set[str]
    mask_params: set[str]


@dataclass
class Comparison:
    left: str
    op: str
    right: str
    pos: int


@dataclass
class Conditional:
    condition: str
    body_start: int
    body_end: int


@dataclass
class Loop:
    header: str
    body: str
    start: int
    body_start: int
    body_end: int


@dataclass
class AnalysisMetrics:
    candidate_functions_examined: int = 0
    comparisons_examined: int = 0


def scrub_comments_and_strings(source: str) -> str:
    """Replace comments and string literal contents with spaces while preserving offsets."""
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
            while i < n - 1:
                if source[i] == "\n":
                    i += 1
                    continue
                if source[i] == "*" and source[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                out[i] = " "
                i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            out[i] = " "
            i += 1
            while i < n:
                if source[i] == "\n":
                    i += 1
                    continue
                out[i] = " "
                if source[i] == "\\":
                    if i + 1 < n and source[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                if source[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        i += 1
    return "".join(out)


def split_params(params: str) -> list[str]:
    parts: list[str] = []
    start = 0
    depth = 0
    for i, ch in enumerate(params):
        if ch in "([":
            depth += 1
        elif ch in ")]" and depth:
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(params[start:i].strip())
            start = i + 1
    tail = params[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def param_name(part: str) -> str | None:
    words = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", part)
    if not words:
        return None
    ignored = {
        "memory",
        "calldata",
        "storage",
        "payable",
        "indexed",
        "uint",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "uint128",
        "uint160",
        "uint256",
        "int",
        "int8",
        "int16",
        "int32",
        "int64",
        "int128",
        "int256",
        "address",
        "bytes",
        "bytes32",
        "bool",
        "string",
    }
    for word in reversed(words):
        if word not in ignored:
            return word
    return None


def parse_param_sets(params: str) -> tuple[set[str], set[str]]:
    arrays: set[str] = set()
    masks: set[str] = set()
    for part in split_params(params):
        name = param_name(part)
        if not name:
            continue
        lowered = name.lower()
        if "[" in part and "]" in part:
            arrays.add(name)
        if "mask" in lowered or "bitmap" in lowered:
            masks.add(name)
    return arrays, masks


def find_matching(src: str, open_pos: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for i in range(open_pos, len(src)):
        if src[i] == open_ch:
            depth += 1
        elif src[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def find_function_open_brace(src: str, start: int) -> tuple[int, int, str, str] | None:
    m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)?", src[start:])
    if not m:
        return None
    name = m.group(1) or "<fallback>"
    cursor = start + m.end()
    while cursor < len(src) and src[cursor].isspace():
        cursor += 1
    if cursor >= len(src) or src[cursor] != "(":
        return None
    params_end = find_matching(src, cursor, "(", ")")
    if params_end < 0:
        return None
    params = src[cursor + 1 : params_end]
    depth = 0
    i = params_end + 1
    while i < len(src):
        ch = src[i]
        if ch == "(":
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        elif depth == 0 and ch == ";":
            return None
        elif depth == 0 and ch == "{":
            return i, params_end, name, params
        i += 1
    return None


def parse_functions(scrubbed: str) -> list[FunctionInfo]:
    functions: list[FunctionInfo] = []
    for match in re.finditer(r"\bfunction\b", scrubbed):
        parsed = find_function_open_brace(scrubbed, match.end())
        if not parsed:
            continue
        brace_pos, _params_end, name, params = parsed
        close_pos = find_matching(scrubbed, brace_pos, "{", "}")
        if close_pos < 0:
            continue
        arrays, masks = parse_param_sets(params)
        functions.append(
            FunctionInfo(
                name=name,
                params=params,
                body=scrubbed[brace_pos + 1 : close_pos],
                signature_start=match.start(),
                body_start=brace_pos + 1,
                body_end=close_pos,
                array_params=arrays,
                mask_params=masks,
            )
        )
    return functions


def blank_ranges(text: str, ranges: Iterable[tuple[int, int]]) -> str:
    chars = list(text)
    for start, end in ranges:
        for i in range(max(0, start), min(len(chars), end)):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def parse_state_names(scrubbed: str, functions: list[FunctionInfo]) -> tuple[set[str], set[str]]:
    without_functions = blank_ranges(scrubbed, ((fn.signature_start, fn.body_end + 1) for fn in functions))
    arrays = set(ARRAY_DECL_RE.findall(without_functions))
    state_vars = set(STATE_VAR_RE.findall(without_functions))
    count_like = {name for name in state_vars if STATE_COUNT_HINT_RE.search(name)}
    count_like.update(name for name in arrays if STATE_COUNT_HINT_RE.search(name))
    return arrays, count_like


def line_for(source: str, pos: int) -> int:
    return source.count("\n", 0, max(0, pos)) + 1


def trim_expr(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith(("!", "~")):
        expr = expr[1:].strip()
    return expr


def extract_side_left(body: str, op_start: int) -> str:
    i = op_start - 1
    while i >= 0 and body[i].isspace():
        i -= 1
    end = i + 1
    while i >= 0 and body[i] not in ";,\n(){}&|":
        i -= 1
    return trim_expr(body[i + 1 : end])


def extract_side_right(body: str, op_end: int) -> str:
    i = op_end
    while i < len(body) and body[i].isspace():
        i += 1
    start = i
    while i < len(body) and body[i] not in ";,\n(){}&|":
        i += 1
    return trim_expr(body[start:i])


def comparisons_in(body: str) -> list[Comparison]:
    comparisons: list[Comparison] = []
    for match in COMPARISON_OP_RE.finditer(body):
        op = match.group(0)
        left = extract_side_left(body, match.start())
        right = extract_side_right(body, match.end())
        if left and right:
            comparisons.append(Comparison(left=left, op=op, right=right, pos=match.start()))
    return comparisons


def length_var(expr: str) -> str | None:
    normalized = re.sub(r"\s+", "", expr)
    m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.length", normalized)
    return m.group(1) if m else None


def is_threshold_expr(expr: str, state_count_vars: set[str]) -> bool:
    if THRESHOLD_WORD_RE.search(expr):
        return True
    if any(re.search(rf"\b{re.escape(name)}\b", expr) for name in state_count_vars):
        return bool(re.search(r"[+\-*/]", expr))
    return False


def is_quorum_comparison(comp: Comparison, state_count_vars: set[str]) -> bool:
    return is_threshold_expr(comp.left, state_count_vars) or is_threshold_expr(comp.right, state_count_vars)


def has_bitmap_test(body: str, mask_params: set[str]) -> bool:
    for mask in mask_params:
        name = re.escape(mask)
        if re.search(rf"(?:\b{name}\b\s*(?:&|>>|<<)|(?:&|>>|<<)\s*\b{name}\b)", body):
            return True
    return False


def has_signature_or_bitmap(body: str, mask_params: set[str]) -> bool:
    return bool(RECOVERY_RE.search(body) or has_bitmap_test(body, mask_params))


def parse_conditionals(body: str) -> list[Conditional]:
    conditionals: list[Conditional] = []
    for match in re.finditer(r"\bif\s*\(", body):
        open_pos = body.find("(", match.start())
        close_pos = find_matching(body, open_pos, "(", ")")
        if close_pos < 0:
            continue
        condition = body[open_pos + 1 : close_pos]
        cursor = close_pos + 1
        while cursor < len(body) and body[cursor].isspace():
            cursor += 1
        if cursor >= len(body):
            continue
        if body[cursor] == "{":
            end = find_matching(body, cursor, "{", "}")
            if end >= 0:
                conditionals.append(Conditional(condition, cursor + 1, end))
        else:
            semi = body.find(";", cursor)
            if semi >= 0:
                conditionals.append(Conditional(condition, cursor, semi + 1))
    return conditionals


def condition_references_validity(condition: str) -> bool:
    patterns = [
        r"\bisSigner\s*\[",
        r"\bisValidator\s*\[",
        r"\bhasRole\s*\(",
        r"\b_checkRole\s*\(",
        r"!=\s*address\s*\(\s*0\s*\)",
        r"address\s*\(\s*0\s*\)\s*!=",
        r"==\s*[A-Za-z_][A-Za-z0-9_]*",
        r"[A-Za-z_][A-Za-z0-9_]*\s*==",
        r"(?:>|<)",
        r"(?:&|>>|<<)",
        r"\becrecover\s*\(",
        r"\bECDSA\s*\.\s*(?:recover|tryRecover)\s*\(",
        r"\bSignatureChecker\s*\.",
        r"\bBLS\s*\.",
    ]
    return any(re.search(pattern, condition) for pattern in patterns)


def increment_positions(body: str, name: str) -> list[int]:
    escaped = re.escape(name)
    patterns = [
        rf"\+\+\s*{escaped}\b",
        rf"\b{escaped}\s*\+\+",
        rf"\b{escaped}\s*\+=\s*1\b",
        rf"\b{escaped}\s*=\s*{escaped}\s*\+\s*1\b",
    ]
    positions: list[int] = []
    for pattern in patterns:
        positions.extend(match.start() for match in re.finditer(pattern, body))
    return sorted(set(positions))


def is_inside_validity_conditional(pos: int, conditionals: list[Conditional]) -> bool:
    return any(
        conditional.body_start <= pos < conditional.body_end
        and condition_references_validity(conditional.condition)
        for conditional in conditionals
    )


def local_ints(body: str) -> set[str]:
    return {
        name
        for name in LOCAL_INT_RE.findall(body)
        if name not in {"i", "j", "k", "idx", "index"}
    }


def clean_and_dirty_counters(
    body: str, comparisons: list[Comparison], conditionals: list[Conditional]
) -> tuple[set[str], list[tuple[str, Comparison, list[int]]]]:
    locals_ = local_ints(body)
    clean: set[str] = set()
    dirty: list[tuple[str, Comparison, list[int]]] = []
    for comp in comparisons:
        candidates: list[str] = []
        if comp.left in locals_ and is_threshold_expr(comp.right, set()):
            candidates.append(comp.left)
        if comp.right in locals_ and is_threshold_expr(comp.left, set()):
            candidates.append(comp.right)
        for name in candidates:
            incs = increment_positions(body, name)
            if not incs:
                continue
            dominated = [is_inside_validity_conditional(pos, conditionals) for pos in incs]
            if all(dominated):
                clean.add(name)
            elif not any(dominated):
                dirty.append((name, comp, incs))
    return clean, dirty


def parse_loops(body: str) -> list[Loop]:
    loops: list[Loop] = []
    for match in re.finditer(r"\bfor\s*\(", body):
        open_pos = body.find("(", match.start())
        close_pos = find_matching(body, open_pos, "(", ")")
        if close_pos < 0:
            continue
        header = body[open_pos + 1 : close_pos]
        cursor = close_pos + 1
        while cursor < len(body) and body[cursor].isspace():
            cursor += 1
        if cursor >= len(body):
            continue
        if body[cursor] == "{":
            end = find_matching(body, cursor, "{", "}")
            if end >= 0:
                loops.append(Loop(header, body[cursor + 1 : end], match.start(), cursor + 1, end))
        else:
            semi = body.find(";", cursor)
            if semi >= 0:
                loops.append(Loop(header, body[cursor:semi + 1], match.start(), cursor, semi + 1))
    return loops


def extract_require_expressions(body: str) -> list[str]:
    expressions: list[str] = []
    for match in re.finditer(r"\brequire\s*\(", body):
        open_pos = body.find("(", match.start())
        close_pos = find_matching(body, open_pos, "(", ")")
        if close_pos >= 0:
            expressions.append(body[open_pos + 1 : close_pos])
    return expressions


def has_positive_check(expr: str, subject: str) -> bool:
    subject_re = re.escape(subject)
    return any(
        re.search(pattern, expr)
        for pattern in (
            rf"\b{subject_re}\b\s*>\s*0\b",
            rf"\b{subject_re}\b\s*>=\s*1\b",
            rf"\b{subject_re}\b\s*!=\s*0\b",
            rf"\b0\b\s*<\s*\b{subject_re}\b",
            rf"\b1\b\s*<=\s*\b{subject_re}\b",
        )
    )


def has_zero_revert(condition: str, subject: str) -> bool:
    subject_re = re.escape(subject)
    return any(
        re.search(pattern, condition)
        for pattern in (
            rf"\b{subject_re}\b\s*==\s*0\b",
            rf"\b{subject_re}\b\s*<=\s*0\b",
            rf"\b0\b\s*==\s*\b{subject_re}\b",
            rf"\b0\b\s*>=\s*\b{subject_re}\b",
        )
    )


def has_zero_rejection(
    body: str,
    array_params: set[str],
    mask_params: set[str],
    clean_counters: set[str],
    conditionals: list[Conditional],
) -> bool:
    require_exprs = extract_require_expressions(body)
    subjects = {f"{name}.length" for name in array_params}
    subjects.update(mask_params)
    subjects.update(clean_counters)

    for expr in require_exprs:
        compact = re.sub(r"\s+", "", expr)
        for subject in subjects:
            if has_positive_check(compact, re.sub(r"\s+", "", subject)):
                return True
        if clean_counters and THRESHOLD_WORD_RE.search(expr) and re.search(r"!=\s*0\b|>\s*0\b", expr):
            if any(re.search(rf"\b{re.escape(counter)}\b\s*(?:>=|>)", expr) for counter in clean_counters):
                return True

    for conditional in conditionals:
        body_slice = body[conditional.body_start : conditional.body_end]
        if "revert" not in body_slice:
            continue
        compact = re.sub(r"\s+", "", conditional.condition)
        for subject in subjects:
            if has_zero_revert(compact, re.sub(r"\s+", "", subject)):
                return True

    return False


def loop_is_signer_aggregation(loop: Loop, array_params: set[str], mask_params: set[str]) -> bool:
    joined = f"{loop.header}\n{loop.body}"
    for array in array_params:
        if re.search(rf"\b{re.escape(array)}\s*\.\s*length\b", joined) and RECOVERY_RE.search(loop.body):
            return True
    return has_bitmap_test(joined, mask_params)


def make_finding(
    source: str,
    file_path: str,
    function: FunctionInfo,
    body_pos: int,
    rule_id: str,
    severity: str,
    title: str,
    evidence: str,
    reason: str,
) -> dict:
    absolute_pos = function.body_start + body_pos
    return {
        "file": file_path,
        "line": line_for(source, absolute_pos),
        "function": function.name,
        "rule_id": rule_id,
        "severity": severity,
        "vuln_class": VULN_CLASS,
        "title": title,
        "evidence": " ".join(evidence.split()),
        "reason": reason,
    }


def analyze_function(
    source: str,
    file_path: str,
    function: FunctionInfo,
    state_arrays: set[str],
    state_count_vars: set[str],
) -> tuple[list[dict], AnalysisMetrics]:
    findings: list[dict] = []
    body = function.body
    comparisons = comparisons_in(body)
    conditionals = parse_conditionals(body)
    clean_counters, dirty_counters = clean_and_dirty_counters(body, comparisons, conditionals)
    loops = parse_loops(body)
    has_signer_aggregation = any(
        loop_is_signer_aggregation(loop, function.array_params, function.mask_params) for loop in loops
    )
    quorum_comparisons = [comp for comp in comparisons if is_quorum_comparison(comp, state_count_vars)]
    metrics = AnalysisMetrics(
        candidate_functions_examined=1 if quorum_comparisons or has_signer_aggregation else 0,
        comparisons_examined=len(quorum_comparisons),
    )

    for name, comp, incs in dirty_counters:
        findings.append(
            make_finding(
                source,
                file_path,
                function,
                comp.pos,
                "UNDOMINATED_APPROVAL_COUNTER",
                "HIGH",
                "Approval counter compared to quorum without validated-increment dominance",
                f"{name} {comp.op} {comp.right if comp.left == name else comp.left}",
                "The counter is compared against a threshold-shaped value, but its increments are not lexically inside membership, validity, ordering, or bitmask predicates.",
            )
        )

    suppress_length_rule = bool(clean_counters)
    if not suppress_length_rule and has_signature_or_bitmap(body, function.mask_params):
        eligible_lengths = function.array_params | state_arrays
        for comp in comparisons:
            left_len = length_var(comp.left)
            right_len = length_var(comp.right)
            if left_len and left_len in eligible_lengths and is_threshold_expr(comp.right, state_count_vars):
                findings.append(
                    make_finding(
                        source,
                        file_path,
                        function,
                        comp.pos,
                        "LENGTH_AS_QUORUM",
                        "HIGH",
                        "Array length is used as the quorum measure",
                        f"{comp.left} {comp.op} {comp.right}",
                        "The comparison measures candidate or submitted-array size while the function separately performs signer validation work.",
                    )
                )
            elif right_len and right_len in eligible_lengths and is_threshold_expr(comp.left, state_count_vars):
                findings.append(
                    make_finding(
                        source,
                        file_path,
                        function,
                        comp.pos,
                        "LENGTH_AS_QUORUM",
                        "HIGH",
                        "Array length is used as the quorum measure",
                        f"{comp.left} {comp.op} {comp.right}",
                        "The comparison measures candidate or submitted-array size while the function separately performs signer validation work.",
                    )
                )

    if has_signer_aggregation and not has_zero_rejection(
        body, function.array_params, function.mask_params, clean_counters, conditionals
    ):
        loop = next(
            loop for loop in loops if loop_is_signer_aggregation(loop, function.array_params, function.mask_params)
        )
        findings.append(
            make_finding(
                source,
                file_path,
                function,
                loop.start,
                "EMPTY_SET_VACUOUS_QUORUM",
                "MEDIUM",
                "Signer aggregation lacks an explicit zero-set rejection",
                f"for ({loop.header})",
                "The function aggregates signers from a parameter array or mask without a local zero-length, zero-count, or zero-mask rejection.",
            )
        )

    return findings, metrics


def scan_file(path: str) -> tuple[list[dict], AnalysisMetrics, str | None]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            source = handle.read()
    except OSError as exc:
        return [], AnalysisMetrics(), f"{path}: {exc}"
    scrubbed = scrub_comments_and_strings(source)
    functions = parse_functions(scrubbed)
    state_arrays, state_count_vars = parse_state_names(scrubbed, functions)
    findings: list[dict] = []
    metrics = AnalysisMetrics()
    absolute = os.path.abspath(path)
    for function in functions:
        function_findings, function_metrics = analyze_function(
            source, absolute, function, state_arrays, state_count_vars
        )
        findings.extend(function_findings)
        metrics.candidate_functions_examined += function_metrics.candidate_functions_examined
        metrics.comparisons_examined += function_metrics.comparisons_examined
    return findings, metrics, None


def collect_solidity_files(target: str) -> list[str]:
    if os.path.isfile(target):
        return [target] if target.endswith(".sol") else []
    files: list[str] = []
    for root, dirs, names in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "node_modules", "cache", "out", "artifacts"})
        for name in sorted(names):
            if name.endswith(".sol"):
                files.append(os.path.join(root, name))
    return sorted(files)


def report_status(
    files_scanned: int, findings: list[dict], errors: list[str], metrics: AnalysisMetrics
) -> str:
    if files_scanned == 0 and errors == ["no Solidity files found"]:
        return "NO_SOLIDITY_FILES_FOUND"
    if errors:
        return "error"
    if findings:
        return "review-needed"
    if files_scanned == 0:
        return "NO_SOLIDITY_FILES_FOUND"
    if metrics.candidate_functions_examined == 0:
        return "NO_CANDIDATES_FOUND"
    return "pass"


def build_report(files_scanned: int, findings: list[dict], errors: list[str], metrics: AnalysisMetrics) -> dict:
    high = sum(1 for finding in findings if finding["severity"] == "HIGH")
    medium = sum(1 for finding in findings if finding["severity"] == "MEDIUM")
    return {
        "schema": SCHEMA,
        "detector": DETECTOR,
        "status": report_status(files_scanned, findings, errors, metrics),
        "vuln_class": VULN_CLASS,
        "findings": findings,
        "summary": {
            "files_scanned": files_scanned,
            "candidate_functions_examined": metrics.candidate_functions_examined,
            "comparisons_examined": metrics.comparisons_examined,
            "findings": len(findings),
            "high": high,
            "medium": medium,
        },
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity file or directory to scan")
    parser.add_argument("--enforce", action="store_true", help="exit 1 when any HIGH finding is present")
    args = parser.parse_args(argv)

    target = os.path.abspath(args.target)
    errors: list[str] = []
    findings: list[dict] = []
    metrics = AnalysisMetrics()
    if not os.path.exists(target):
        errors.append(f"target does not exist: {target}")
        files = []
    else:
        files = collect_solidity_files(target)
        if not files:
            errors.append("no Solidity files found")
        for path in files:
            file_findings, file_metrics, error = scan_file(path)
            findings.extend(file_findings)
            metrics.candidate_functions_examined += file_metrics.candidate_functions_examined
            metrics.comparisons_examined += file_metrics.comparisons_examined
            if error:
                errors.append(error)

    findings.sort(key=lambda f: (f["file"], f["line"], f["rule_id"]))
    report = build_report(len(files), findings, errors, metrics)
    report = display_paths(report, target, args.target)
    print(json.dumps(report, indent=2, sort_keys=True))
    summary = report["summary"]
    print(
        f"{DETECTOR}: status={report['status']}, scanned {summary['files_scanned']} Solidity file(s), "
        f"candidate_functions_examined={summary['candidate_functions_examined']}, "
        f"comparisons_examined={summary['comparisons_examined']}, findings={summary['findings']} "
        f"(HIGH={summary['high']}, MEDIUM={summary['medium']}), errors={len(errors)}",
        file=sys.stderr,
    )
    if report["status"] == "NO_SOLIDITY_FILES_FOUND":
        return 3
    if errors:
        return 2
    if args.enforce and report["summary"]["high"]:
        return 1
    if args.enforce and report["status"] == "NO_CANDIDATES_FOUND":
        return 3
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
