#!/usr/bin/env python3
"""Read-only detector for verified-set vs consumed-set cardinality mismatch."""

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
from pathlib import Path
from typing import Any


DETECTOR = "fdc-consumer-cardinality-mismatch-audit"
VULN_CLASS = "fdc-consumer-cardinality-mismatch"

COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.M,
)
FUNC_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
CALL_RE = re.compile(r"\b(?P<callee>(?:[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)*[A-Za-z_][A-Za-z0-9_]*)\s*\(")
ASSIGNMENT_RE = re.compile(
    r"(?:(?:[A-Za-z_][A-Za-z0-9_]*(?:\s*\[\s*\])?(?:\s+(?:calldata|memory|storage))?|"
    r"u?int(?:256|128|96|64|32|16|8)?|bytes(?:32|16|8)?|bool|address)\s+)?"
    r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<expr>[^;{}]+);",
    re.S,
)
REQUIRE_RE = re.compile(r"\brequire\s*\((?P<args>[^;{}]*)\)", re.S)
MERKLE_ROOT_CHECK_RE = re.compile(r"\bmerkle\s*Root\b|\bmerkleRoot\b", re.I)
PROOFISH_RE = re.compile(r"(?:proof|sibling|path|root|signature|signer|attest)", re.I)
DATAISH_FIELD_RE = re.compile(
    r"(?:leaves?|items?|records?|claims?|entries|payloads?|messages?|transactions?|publicInputs?|outputs?|batch|set)",
    re.I,
)
VALUE_MOVE_RE = re.compile(
    r"\b(?:safeTransferFrom|transferFrom|safeTransfer|transfer|_?mint|_?process[A-Za-z0-9_]*|"
    r"_?settle[A-Za-z0-9_]*|_?credit[A-Za-z0-9_]*|_?withdraw[A-Za-z0-9_]*|_?push[A-Za-z0-9_]*)\s*\(",
    re.I,
)
EXCLUDED_DIRS = {
    ".git",
    "node_modules",
    "out",
    "cache",
    "artifacts",
    "broadcast",
    "coverage",
}
EXCLUDED_FILE_RE = re.compile(
    r"(?:manifest|lockfile|package-lock|yarn-lock|hash[-_]?manifest|checksums?|hashes?)",
    re.I,
)


@dataclass(frozen=True)
class FunctionParam:
    name: str
    text: str
    is_array: bool
    location: str | None


@dataclass(frozen=True)
class FunctionBlock:
    name: str
    start: int
    body_start: int
    end: int
    source: str
    body: str
    params: dict[str, FunctionParam]


@dataclass(frozen=True)
class VerificationSignal:
    start: int
    callee: str
    args: str
    evidence: str
    verified_sources: tuple[str, ...]


@dataclass(frozen=True)
class LoopBlock:
    kind: str
    start: int
    end: int
    header: str
    condition: str
    text: str


@dataclass(frozen=True)
class BoundOrigin:
    kind: str
    expr: str
    source: str
    detail: str


@dataclass(frozen=True)
class ValueMove:
    start: int
    evidence: str


def blank_preserving_newlines(match: re.Match[str]) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def strip_comments_and_strings(text: str) -> str:
    return COMMENT_OR_STRING_RE.sub(blank_preserving_newlines, text)


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def compact(text: str, limit: int = 360) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def normalize_expr(text: str) -> str:
    return re.sub(r"\s+", "", strip_enclosing_parens(text.strip()))


def strip_enclosing_parens(text: str) -> str:
    current = text.strip()
    while current.startswith("(") and current.endswith(")"):
        close = find_matching_pair(current, 0, "(", ")")
        if close != len(current) - 1:
            break
        current = current[1:-1].strip()
    return current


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


def split_top_level(text: str, separator: str) -> list[str]:
    parts: list[str] = []
    start = 0
    paren = bracket = brace = 0
    for index, char in enumerate(text):
        if char == "(":
            paren += 1
        elif char == ")":
            paren -= 1
        elif char == "[":
            bracket += 1
        elif char == "]":
            bracket -= 1
        elif char == "{":
            brace += 1
        elif char == "}":
            brace -= 1
        elif char == separator and paren == 0 and bracket == 0 and brace == 0:
            parts.append(text[start:index].strip())
            start = index + 1
    parts.append(text[start:].strip())
    return [part for part in parts if part]


def parse_params(header: str) -> dict[str, FunctionParam]:
    open_paren = header.find("(")
    if open_paren == -1:
        return {}
    close_paren = find_matching_pair(header, open_paren, "(", ")")
    if close_paren == -1:
        return {}

    params: dict[str, FunctionParam] = {}
    for part in split_top_level(header[open_paren + 1 : close_paren], ","):
        tokens = IDENT_RE.findall(part)
        if not tokens:
            continue
        name = tokens[-1]
        location = next((token for token in tokens if token in {"calldata", "memory", "storage"}), None)
        params[name] = FunctionParam(
            name=name,
            text=part,
            is_array="[]" in part,
            location=location,
        )
    return params


def extract_functions(code: str) -> list[FunctionBlock]:
    functions: list[FunctionBlock] = []
    for match in FUNC_RE.finditer(code):
        brace = code.find("{", match.end())
        semicolon = code.find(";", match.end())
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue
        end = find_matching_pair(code, brace, "{", "}")
        if end == -1:
            continue
        source = code[match.start() : end + 1]
        header = source[: source.find("{")]
        functions.append(
            FunctionBlock(
                name=match.group("name"),
                start=match.start(),
                body_start=brace + 1,
                end=end,
                source=source,
                body=code[brace + 1 : end],
                params=parse_params(header),
            )
        )
    return functions


def call_args_at(text: str, open_paren: int) -> tuple[str, int] | None:
    close = find_matching_pair(text, open_paren, "(", ")")
    if close == -1:
        return None
    return text[open_paren + 1 : close], close


def is_verification_call(callee: str, args: str, function_source: str) -> bool:
    callee_norm = normalize_expr(callee).lower()
    leaf = callee_norm.split(".")[-1]
    leaf_clean = leaf.lstrip("_")
    args_lower = args.lower()
    source_lower = function_source.lower()
    has_proof_context = bool(re.search(r"\b(proof|root|merkleroot|merkle|attestation|bytes32)\b", args_lower))

    if "merkleproof.verify" in callee_norm:
        return True
    if leaf_clean in {"verifymerkleproof", "verifyattestation", "verifyproof"}:
        return True
    if leaf_clean == "verify" and has_proof_context:
        return True
    if leaf_clean.startswith("verify") and has_proof_context:
        return True
    if "ifdcverification" in source_lower and "verify" in leaf:
        return True
    return False


def is_merkle_root_check(args: str) -> bool:
    return bool(MERKLE_ROOT_CHECK_RE.search(args) and re.search(r"==|!=", args) and "keccak" in args.lower())


def source_is_proofish(source: str) -> bool:
    tail = source.split(".")[-1]
    return bool(PROOFISH_RE.search(tail))


def source_is_dataish(source: str, params: dict[str, FunctionParam]) -> bool:
    if source in params and params[source].is_array:
        return True
    tail = source.split(".")[-1]
    return bool(DATAISH_FIELD_RE.search(tail)) and not source_is_proofish(source)


def collect_verified_sources(args: str, params: dict[str, FunctionParam]) -> tuple[str, ...]:
    sources: set[str] = set()

    for name, param in params.items():
        if param.is_array and not source_is_proofish(name) and re.search(rf"\b{re.escape(name)}\b", args):
            sources.add(name)

    for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\b", args):
        base, field = match.group(1), match.group(2)
        if base not in params:
            continue
        if field == "length":
            if not source_is_proofish(base):
                sources.add(base)
            continue
        source = f"{base}.{field}"
        if source_is_dataish(source, params):
            sources.add(source)

    return tuple(sorted(sources))


def extract_verification_signals(function: FunctionBlock) -> list[VerificationSignal]:
    signals: list[VerificationSignal] = []
    for match in CALL_RE.finditer(function.body):
        open_paren = function.body.find("(", match.end() - 1)
        parsed = call_args_at(function.body, open_paren)
        if parsed is None:
            continue
        args, close = parsed
        callee = match.group("callee")
        if not is_verification_call(callee, args, function.source):
            continue
        evidence = function.body[match.start() : close + 1]
        signals.append(
            VerificationSignal(
                start=function.body_start + match.start(),
                callee=compact(callee, 120),
                args=args,
                evidence=compact(evidence),
                verified_sources=collect_verified_sources(args, function.params),
            )
        )

    for match in REQUIRE_RE.finditer(function.body):
        args = match.group("args")
        if not is_merkle_root_check(args):
            continue
        signals.append(
            VerificationSignal(
                start=function.body_start + match.start(),
                callee="merkleRoot equality check",
                args=args,
                evidence=compact(match.group(0)),
                verified_sources=collect_verified_sources(args, function.params),
            )
        )

    return signals


def extract_loop_blocks(function: FunctionBlock) -> list[LoopBlock]:
    loops: list[LoopBlock] = []
    for match in re.finditer(r"\bfor\s*\(", function.body):
        paren_open = function.body.find("(", match.start())
        paren_close = find_matching_pair(function.body, paren_open, "(", ")")
        if paren_close == -1:
            continue
        header = function.body[paren_open + 1 : paren_close]
        parts = split_top_level(header, ";")
        condition = parts[1] if len(parts) >= 2 else header
        loop_end = loop_end_after_header(function.body, paren_close + 1)
        if loop_end == -1:
            continue
        loops.append(
            LoopBlock(
                kind="for",
                start=function.body_start + match.start(),
                end=function.body_start + loop_end,
                header=header,
                condition=condition,
                text=function.body[match.start() : loop_end],
            )
        )

    for match in re.finditer(r"\bwhile\s*\(", function.body):
        paren_open = function.body.find("(", match.start())
        paren_close = find_matching_pair(function.body, paren_open, "(", ")")
        if paren_close == -1:
            continue
        condition = function.body[paren_open + 1 : paren_close]
        loop_end = loop_end_after_header(function.body, paren_close + 1)
        if loop_end == -1:
            continue
        loops.append(
            LoopBlock(
                kind="while",
                start=function.body_start + match.start(),
                end=function.body_start + loop_end,
                header=condition,
                condition=condition,
                text=function.body[match.start() : loop_end],
            )
        )

    return sorted(loops, key=lambda loop: loop.start)


def loop_end_after_header(body: str, cursor: int) -> int:
    while cursor < len(body) and body[cursor].isspace():
        cursor += 1
    if cursor < len(body) and body[cursor] == "{":
        close = find_matching_pair(body, cursor, "{", "}")
        return -1 if close == -1 else close + 1
    semicolon = body.find(";", cursor)
    return -1 if semicolon == -1 else semicolon + 1


def loop_variables(loop: LoopBlock) -> set[str]:
    if loop.kind != "for":
        return set()
    parts = split_top_level(loop.header, ";")
    if not parts:
        return set()
    init = parts[0]
    names = IDENT_RE.findall(init)
    if not names:
        return set()
    if "=" in init:
        left = init.split("=", 1)[0]
        left_names = IDENT_RE.findall(left)
        return {left_names[-1]} if left_names else set()
    return {names[-1]}


def candidate_bound_exprs(loop: LoopBlock) -> list[str]:
    condition = loop.condition
    candidates: list[str] = []
    vars_in_loop = loop_variables(loop)
    comparison_re = re.compile(
        r"(?P<left>[A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*"
        r"(?P<op><=|<|>=|>)\s*"
        r"(?P<right>[^&|;]+)"
    )
    for match in comparison_re.finditer(condition):
        left = match.group("left").strip()
        right = match.group("right").strip()
        op = match.group("op")
        left_name = IDENT_RE.findall(left)
        right_name = IDENT_RE.findall(right)
        if vars_in_loop:
            if left_name and left_name[-1] in vars_in_loop and op in {"<", "<="}:
                candidates.append(right)
            elif right_name and right_name[-1] in vars_in_loop and op in {">", ">="}:
                candidates.append(left)
        else:
            candidates.append(right if op in {"<", "<="} else left)
    return [strip_condition_tail(candidate) for candidate in candidates]


def strip_condition_tail(expr: str) -> str:
    expr = re.split(r"\s*(?:&&|\|\|)\s*", expr, maxsplit=1)[0]
    return strip_enclosing_parens(expr.strip())


def local_origins_before(function: FunctionBlock, absolute_offset: int) -> dict[str, BoundOrigin]:
    relative_end = max(0, absolute_offset - function.body_start)
    prefix = function.body[:relative_end]
    origins: dict[str, BoundOrigin] = {}
    for match in ASSIGNMENT_RE.finditer(prefix):
        var = match.group("var")
        expr = match.group("expr")
        origin = classify_origin(expr, function.params, origins)
        if origin is not None:
            origins[var] = BoundOrigin(
                kind=f"local_alias:{origin.kind}",
                expr=var,
                source=origin.source,
                detail=f"{var} aliases {origin.detail}",
            )
    return origins


def classify_origin(
    expr: str,
    params: dict[str, FunctionParam],
    local_origins: dict[str, BoundOrigin] | None = None,
) -> BoundOrigin | None:
    local_origins = local_origins or {}
    cleaned = normalize_expr(expr)

    cast_match = re.fullmatch(r"(?:uint(?:256|128|96|64|32|16|8)?|int(?:256|128|96|64|32|16|8)?)\((.+)\)", cleaned)
    if cast_match:
        cleaned = normalize_expr(cast_match.group(1))

    if cleaned in local_origins:
        return local_origins[cleaned]

    if cleaned in params:
        return BoundOrigin("function_parameter", cleaned, cleaned, f"function parameter {cleaned}")

    length_match = re.fullmatch(r"(.+)\.length", cleaned)
    if length_match:
        source = length_match.group(1)
        base = source.split(".", 1)[0]
        if base in params:
            return BoundOrigin("parameter_or_field_length", cleaned, source, f"{source}.length")

    field_match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)", cleaned)
    if field_match and field_match.group(1) in params:
        base = field_match.group(1)
        field = field_match.group(2)
        param = params[base]
        location = param.location or "parameter"
        return BoundOrigin("struct_field_parameter", cleaned, f"{base}.{field}", f"{location} field {base}.{field}")

    return None


def bound_matches_verified_length(origin: BoundOrigin, verified_sources: tuple[str, ...]) -> bool:
    if "length" not in origin.kind:
        return False
    return any(normalize_expr(origin.source) == normalize_expr(source) for source in verified_sources)


def bound_is_clamped_to_verified(
    function: FunctionBlock, origin: BoundOrigin, verified_sources: tuple[str, ...]
) -> bool:
    # A caller-influenced bound that is EXPLICITLY constrained to a verified source's
    # length: require(bound <= src.length) / require(src.length >= bound) /
    # bound = min(bound, src.length). This cannot consume an unverified slot, so it is the
    # SAFE pattern, not the vuln. Tied strictly to verified_sources so a clamp against
    # an UNVERIFIED length never suppresses a real finding.
    bound = re.escape(origin.expr.strip())
    body = normalize_expr(function.body)
    for source in verified_sources:
        src = re.escape(normalize_expr(source))
        length = rf"{src}\s*\.\s*length"
        patterns = [
            rf"require\s*\([^;{{}}]*\b{bound}\b\s*(?:<=|<|==)\s*{length}",
            rf"require\s*\([^;{{}}]*{length}\s*(?:>=|>|==)\s*\b{bound}\b",
            rf"\b{bound}\b\s*=\s*(?:[A-Za-z_][A-Za-z0-9_.]*\.)?min\s*\([^;{{}}]*{length}",
        ]
        if any(re.search(pat, body, re.I) for pat in patterns):
            return True
    return False


def loop_references_verified_source(loop: LoopBlock, verified_sources: tuple[str, ...]) -> bool:
    text = normalize_expr(loop.text)
    for source in verified_sources:
        normalized = normalize_expr(source)
        if f"{normalized}[" in text or f"{normalized}.length" in text:
            return True
    return False


def find_value_move(function: FunctionBlock, loop: LoopBlock) -> ValueMove | None:
    relative_loop_start = loop.start - function.body_start
    relative_loop_end = loop.end - function.body_start
    search_regions = [
        (relative_loop_start, function.body[relative_loop_start:relative_loop_end]),
        (relative_loop_end, function.body[relative_loop_end:]),
    ]
    for base, region in search_regions:
        match = VALUE_MOVE_RE.search(region)
        if match:
            statement_end = region.find(";", match.start())
            if statement_end == -1:
                statement_end = min(len(region), match.end() + 120)
            evidence = region[match.start() : statement_end + 1]
            return ValueMove(function.body_start + base + match.start(), compact(evidence))
    return None


def build_finding(
    path: Path,
    raw_text: str,
    function: FunctionBlock,
    verification: VerificationSignal,
    loop: LoopBlock,
    origin: BoundOrigin,
    value_move: ValueMove,
    loop_consumes_verified_source: bool,
    index: int,
) -> dict[str, Any]:
    methodology = (
        "Confirm the loop bound and the proof-committed count derive from the same source; "
        "trace whether extra slots can be attacker-inserted and skipped on one accounting side."
    )
    return {
        "id": f"FDC-CARDINALITY-MISMATCH-{index:03d}",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "severity": "HIGH",
        "title": "Proof/attestation verifies one item set but settlement consumes a separate caller-influenced count",
        "file": str(path),
        "line": line_for(raw_text, loop.start),
        "function": function.name,
        "evidence": {
            "verification_line": line_for(raw_text, verification.start),
            "verification": verification.evidence,
            "loop_line": line_for(raw_text, loop.start),
            "loop": compact(loop.text),
            "value_move_line": line_for(raw_text, value_move.start),
            "value_move": value_move.evidence,
        },
        "methodology_note": methodology,
        "signals": {
            "proof_verification_call": True,
            "verification_callee": verification.callee,
            "verified_sources": list(verification.verified_sources),
            "settlement_loop": True,
            "loop_bound_expression": origin.expr,
            "loop_bound_provenance": origin.kind,
            "loop_bound_source": origin.source,
            "loop_bound_differs_from_verified_length": True,
            "loop_references_verified_source": loop_consumes_verified_source,
            "value_moving_or_state_mutating_call": True,
            "methodology_note": methodology,
        },
    }


def scan_file(path: Path) -> list[dict[str, Any]]:
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    code = strip_comments_and_strings(raw_text)
    findings: list[dict[str, Any]] = []

    for function in extract_functions(code):
        verifications = extract_verification_signals(function)
        if not verifications:
            continue
        loops = extract_loop_blocks(function)
        if not loops:
            continue
        for verification in verifications:
            for loop in loops:
                local_origins = local_origins_before(function, loop.start)
                for bound_expr in candidate_bound_exprs(loop):
                    origin = classify_origin(bound_expr, function.params, local_origins)
                    if origin is None:
                        continue
                    if bound_matches_verified_length(origin, verification.verified_sources):
                        continue
                    if bound_is_clamped_to_verified(function, origin, verification.verified_sources):
                        continue
                    value_move = find_value_move(function, loop)
                    if value_move is None:
                        continue
                    loop_consumes_verified = loop_references_verified_source(loop, verification.verified_sources)
                    findings.append(
                        build_finding(
                            path,
                            raw_text,
                            function,
                            verification,
                            loop,
                            origin,
                            value_move,
                            loop_consumes_verified,
                            len(findings) + 1,
                        )
                    )
                    break
    return findings


def is_source_file(path: Path) -> bool:
    if path.suffix != ".sol":
        return False
    return not bool(EXCLUDED_FILE_RE.search(path.name))


def iter_solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if is_source_file(target) else []
    files: list[Path] = []
    for root, dirs, names in os.walk(target):
        dirs[:] = [name for name in dirs if name not in EXCLUDED_DIRS]
        for name in names:
            candidate = Path(root) / name
            if is_source_file(candidate):
                files.append(candidate)
    return sorted(files)


def severity_summary(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for finding in findings:
        severity = str(finding.get("severity", "")).upper()
        if severity in counts:
            counts[severity] += 1
    return counts


def summarize(findings: list[dict[str, Any]], files_scanned: int) -> dict[str, Any]:
    by_severity = severity_summary(findings)
    return {
        "files_scanned": files_scanned,
        "findings": len(findings),
        "high": by_severity["HIGH"],
        "by_severity": by_severity,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", nargs="?", help="Solidity .sol file to scan")
    parser.add_argument("--repo", help="Repository or directory to scan recursively for .sol files")
    args = parser.parse_args(argv)
    if bool(args.target) == bool(args.repo):
        parser.error("provide exactly one positional <path.sol> or --repo DIR")
    return args


def emit_result(target: Path, typed_target: str, mode: str, findings: list[dict[str, Any]], files_scanned: int, errors: list[str]) -> int:
    result: dict[str, Any] = {
        "schema": "openwatch.findings.v1",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "target": str(target),
        "mode": mode,
        "status": "error" if errors else ("review-needed" if findings else "pass"),
        "summary": summarize(findings, files_scanned),
        "findings": findings,
        "errors": errors,
    }
    print(json.dumps(display_paths(result, target, typed_target), indent=2, sort_keys=True))
    return 0 if not errors else 2


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    mode = "repo" if args.repo else "file"
    target_arg = args.repo if args.repo else args.target
    target = Path(str(target_arg)).expanduser().resolve()

    if not target.exists():
        return emit_result(target, str(target_arg), mode, [], 0, [f"target does not exist: {target}"])

    files = iter_solidity_files(target)
    findings: list[dict[str, Any]] = []
    errors: list[str] = [] if files else ["no Solidity files found"]
    for file_path in files:
        try:
            findings.extend(scan_file(file_path))
        except OSError as exc:
            errors.append(f"{file_path}: {exc}")

    return emit_result(target, str(target_arg), mode, findings, len(files), errors)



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
    sys.exit(main(sys.argv[1:]))
