#!/usr/bin/env python3
"""Detect positive verification-cache key underbinding in Solidity.

The detector is intentionally heuristic and stdlib-only. It is read-only: it
only reads Solidity inputs and writes results to stdout/stderr.
"""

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
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple


TOOL = "verification-cache-key-underbinding-audit"
SCHEMA = "openwatch.findings.v1"

STATUS_UNDERBOUND = "VCU-001 UNDERBOUND_VERIFICATION_CACHE"
STATUS_UNRESOLVABLE = "VCU-002 CACHE_KEY_UNRESOLVABLE"
STATUS_NO_CANDIDATES = "NO_CANDIDATES_FOUND"
STATUS_NO_FILES = "NO_FILES_SCANNED"

SEVERITY_HIGH = "HIGH"
SEVERITY_ERROR = "ERROR"
SEVERITY_INFO = "INFO"

CONTROL_CALLS = {
    "if",
    "for",
    "while",
    "require",
    "assert",
    "revert",
    "return",
    "emit",
    "keccak256",
    "sha256",
    "ripemd160",
    "abi.encode",
    "abi.encodepacked",
    "abi.decode",
    "bytes.concat",
}

VERIFY_NAME_RE = re.compile(
    r"(verify|verifier|validate|validat|check|proof|rangeproof|recover|signature|isvalid)",
    re.IGNORECASE,
)
SUCCESS_CACHE_NAME_RE = re.compile(
    r"(cache|verified|validated|checked|proofok|proof_ok|ok|passed|valid|rangeproof)",
    re.IGNORECASE,
)
REPLAY_NAME_RE = re.compile(
    r"(used|spent|nullifier|nonce|seen|consumed|replay|claimed)",
    re.IGNORECASE,
)


@dataclass
class FunctionBlock:
    name: str
    params_text: str
    params: List[str]
    body: str
    start_line: int
    file: str


@dataclass
class CacheAccess:
    var: str
    key_expr: str
    line: int
    text: str
    polarity: str


@dataclass
class AnalysisState:
    files_scanned: List[str] = field(default_factory=list)
    candidate_functions_examined: int = 0
    results: List[dict] = field(default_factory=list)


def strip_comments_preserve_lines(source: str) -> str:
    out: List[str] = []
    i = 0
    in_line = False
    in_block = False
    in_str: Optional[str] = None
    while i < len(source):
        ch = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""
        if in_line:
            if ch == "\n":
                in_line = False
                out.append(ch)
            else:
                out.append(" ")
            i += 1
            continue
        if in_block:
            if ch == "*" and nxt == "/":
                out.extend([" ", " "])
                in_block = False
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\":
                if i + 1 < len(source):
                    out.append(source[i + 1])
                    i += 2
                else:
                    i += 1
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"'):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line = True
            out.extend([" ", " "])
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block = True
            out.extend([" ", " "])
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def line_at(source: str, pos: int) -> int:
    return source.count("\n", 0, pos) + 1


def find_matching(source: str, open_pos: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    in_str: Optional[str] = None
    i = open_pos
    while i < len(source):
        ch = source[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"'):
            in_str = ch
            i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def split_top_level(text: str, delimiter: str = ",") -> List[str]:
    parts: List[str] = []
    start = 0
    paren = bracket = brace = 0
    in_str: Optional[str] = None
    i = 0
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"'):
            in_str = ch
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace -= 1
        elif ch == delimiter and paren == 0 and bracket == 0 and brace == 0:
            piece = text[start:i].strip()
            if piece:
                parts.append(piece)
            start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def parse_params(params_text: str) -> List[str]:
    names: List[str] = []
    for raw in split_top_level(params_text):
        cleaned = re.sub(r"\s+", " ", raw.strip())
        if not cleaned:
            continue
        cleaned = re.sub(r"\b(memory|calldata|storage|payable|indexed)\b", " ", cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        tokens = cleaned.split(" ")
        if not tokens:
            continue
        name = tokens[-1].strip()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name) and not re.match(
            r"^(uint|int|bytes|string|address|bool|mapping)([0-9]*)?$", name
        ):
            names.append(name)
    return names


def extract_functions(source: str, file_path: str) -> List[FunctionBlock]:
    functions: List[FunctionBlock] = []
    for match in re.finditer(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", source):
        name = match.group(1)
        params_open = source.find("(", match.end() - 1)
        params_close = find_matching(source, params_open, "(", ")")
        if params_close < 0:
            continue
        brace_open = source.find("{", params_close)
        semicolon = source.find(";", params_close, brace_open if brace_open >= 0 else len(source))
        if brace_open < 0 or semicolon >= 0:
            continue
        brace_close = find_matching(source, brace_open, "{", "}")
        if brace_close < 0:
            continue
        params_text = source[params_open + 1 : params_close]
        body = source[brace_open + 1 : brace_close]
        functions.append(
            FunctionBlock(
                name=name,
                params_text=params_text,
                params=parse_params(params_text),
                body=body,
                start_line=line_at(source, match.start()),
                file=file_path,
            )
        )
    return functions


def identifier_present(expr: str, name: str) -> bool:
    return re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", expr) is not None


def params_in_expr(expr: str, params: Sequence[str]) -> Set[str]:
    return {param for param in params if identifier_present(expr, param)}


def find_statement_start(body: str, pos: int) -> int:
    candidates = [body.rfind(";", 0, pos), body.rfind("{", 0, pos), body.rfind("}", 0, pos)]
    return max(candidates) + 1


def find_statement_end(body: str, pos: int) -> int:
    semi = body.find(";", pos)
    brace = body.find("}", pos)
    ends = [x for x in (semi, brace) if x >= 0]
    return min(ends) + 1 if ends else len(body)


def classify_hit_polarity(body: str, access_start: int, access_end: int) -> Tuple[str, str]:
    """Classify cache-hit polarity.

    HIT_ACCEPTS_SUCCESS is the vulnerable direction: a hit accepts and skips
    verification. HIT_REJECTS_REPLAY is the replay/nullifier inverse.
    """
    before = body[max(0, access_start - 80) : access_start]
    after = body[access_end : min(len(body), access_end + 220)]
    statement = body[find_statement_start(body, access_start) : find_statement_end(body, access_end)]
    window = before + body[access_start:access_end] + after

    compact_statement = re.sub(r"\s+", " ", statement).strip()
    compact_window = re.sub(r"\s+", " ", window).strip()

    if re.search(r"\brequire\s*\(\s*!\s*[^;]+", compact_window):
        return "HIT_REJECTS_REPLAY", compact_statement
    if re.search(r"\bif\s*\([^)]*\)\s*(?:\{[^{}]*\})?\s*revert\b", compact_window):
        return "HIT_REJECTS_REPLAY", compact_statement
    if re.search(r"\bif\s*\([^)]*\)\s*\{[^{}]*\brevert\b", compact_window):
        return "HIT_REJECTS_REPLAY", compact_statement
    if re.search(r"\bif\s*\([^)]*\)\s*return\s+false\s*;", compact_window):
        return "HIT_REJECTS_REPLAY", compact_statement

    if re.search(r"\bif\s*\([^)]*\)\s*return\s+true\s*;", compact_window):
        return "HIT_ACCEPTS_SUCCESS", compact_statement
    if re.search(r"\bif\s*\([^)]*\)\s*\{[^{}]*\breturn\s+true\s*;", compact_window):
        return "HIT_ACCEPTS_SUCCESS", compact_statement
    if re.search(r"\bif\s*\([^)]*\)\s*\{[^{}]*\b[A-Za-z_][A-Za-z0-9_]*\s*=\s*true\s*;", compact_window):
        return "HIT_ACCEPTS_SUCCESS", compact_statement

    return "HIT_OBSERVES_WITHOUT_SHORT_CIRCUIT", compact_statement


def extract_cache_accesses(func: FunctionBlock) -> List[CacheAccess]:
    accesses: List[CacheAccess] = []
    for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\[", func.body):
        var = match.group(1)
        bracket_open = func.body.find("[", match.start())
        bracket_close = find_matching(func.body, bracket_open, "[", "]")
        if bracket_close < 0:
            continue
        key_expr = func.body[bracket_open + 1 : bracket_close].strip()
        polarity, text = classify_hit_polarity(func.body, match.start(), bracket_close + 1)
        accesses.append(
            CacheAccess(
                var=var,
                key_expr=key_expr,
                line=func.start_line + line_at(func.body, match.start()) - 1,
                text=text,
                polarity=polarity,
            )
        )
    return accesses


def success_cache_write_exists(func: FunctionBlock, access: CacheAccess) -> bool:
    escaped_var = re.escape(access.var)
    escaped_key = re.escape(access.key_expr)
    direct_true = re.compile(rf"\b{escaped_var}\s*\[\s*{escaped_key}\s*\]\s*=\s*true\s*;")
    if direct_true.search(func.body):
        return True
    if SUCCESS_CACHE_NAME_RE.search(access.var):
        return True
    return False


def read_parenthesized_call(expr: str, name_start: int) -> Optional[Tuple[str, str, int, int]]:
    name_match = re.match(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", expr[name_start:])
    if not name_match:
        return None
    name = name_match.group(0)
    open_pos = name_start + len(name)
    while open_pos < len(expr) and expr[open_pos].isspace():
        open_pos += 1
    if open_pos >= len(expr) or expr[open_pos] != "(":
        return None
    close_pos = find_matching(expr, open_pos, "(", ")")
    if close_pos < 0:
        return None
    return name, expr[open_pos + 1 : close_pos], open_pos, close_pos


def extract_key_inputs_from_expr(expr: str, params: Sequence[str]) -> Tuple[Optional[Set[str]], str]:
    compact = expr.strip()
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", compact):
        return None, "key expression is an identifier with no resolved assignment"
    idx = compact.find("keccak256")
    if idx < 0:
        return None, "key expression does not contain keccak256"
    call = read_parenthesized_call(compact, idx)
    if not call:
        return None, "keccak256 call could not be parsed"
    _name, inner, _open, _close = call
    abi_idx = re.search(r"\babi\.encode(?:Packed)?\s*\(", inner)
    if not abi_idx:
        return None, "keccak256 input is not abi.encode or abi.encodePacked"
    abi_call = read_parenthesized_call(inner, abi_idx.start())
    if not abi_call:
        return None, "abi.encode argument list could not be parsed"
    _abi_name, args_text, _abi_open, _abi_close = abi_call
    args = split_top_level(args_text)
    key_inputs: Set[str] = set()
    for arg in args:
        key_inputs.update(params_in_expr(arg, params))
    return key_inputs, "resolved"


def collect_key_assignments(func: FunctionBlock, params: Sequence[str]) -> Dict[str, Tuple[Optional[Set[str]], str]]:
    assignments: Dict[str, Tuple[Optional[Set[str]], str]] = {}
    for statement in re.finditer(r"([^;=]+?)=\s*([^;]+);", func.body, re.DOTALL):
        lhs = statement.group(1).strip()
        rhs = statement.group(2).strip()
        lhs_tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", lhs)
        if not lhs_tokens:
            continue
        var = lhs_tokens[-1]
        if "keccak256" not in rhs and "abi.encode" not in rhs:
            continue
        assignments[var] = extract_key_inputs_from_expr(rhs, params)
    return assignments


def resolve_key_inputs(
    access: CacheAccess, assignments: Dict[str, Tuple[Optional[Set[str]], str]], params: Sequence[str]
) -> Tuple[Optional[Set[str]], str]:
    key_expr = access.key_expr.strip()
    if key_expr in assignments:
        return assignments[key_expr]
    return extract_key_inputs_from_expr(key_expr, params)


def verification_consumed_params(func: FunctionBlock) -> Tuple[Set[str], List[str]]:
    consumed: Set[str] = set()
    evidence: List[str] = []
    body = func.body
    for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*\(", body):
        name = match.group(1)
        lname = name.lower()
        if lname in CONTROL_CALLS or lname.endswith(".encode") or lname.endswith(".encodepacked"):
            continue
        if not VERIFY_NAME_RE.search(name):
            continue
        call = read_parenthesized_call(body, match.start())
        if not call:
            continue
        _name, args_text, _open, close = call
        args = split_top_level(args_text)
        params_here: Set[str] = set()
        for arg in args:
            params_here.update(params_in_expr(arg, func.params))
        if params_here:
            consumed.update(params_here)
            snippet = re.sub(r"\s+", " ", body[match.start() : close + 1]).strip()
            evidence.append(snippet[:240])
    return consumed, evidence


def is_candidate_function(accesses: Sequence[CacheAccess], func: FunctionBlock) -> bool:
    if not accesses:
        return False
    if any(access.polarity in {"HIT_ACCEPTS_SUCCESS", "HIT_REJECTS_REPLAY"} for access in accesses):
        return True
    if any(SUCCESS_CACHE_NAME_RE.search(access.var) or REPLAY_NAME_RE.search(access.var) for access in accesses):
        return True
    if VERIFY_NAME_RE.search(func.body):
        return True
    return False


def analyze_function(func: FunctionBlock, state: AnalysisState) -> None:
    accesses = extract_cache_accesses(func)
    if not is_candidate_function(accesses, func):
        return

    state.candidate_functions_examined += 1
    assignments = collect_key_assignments(func, func.params)
    consumed, verifier_evidence = verification_consumed_params(func)

    for access in accesses:
        if access.polarity != "HIT_ACCEPTS_SUCCESS":
            continue
        if not success_cache_write_exists(func, access):
            continue
        if not consumed:
            continue

        key_inputs, reason = resolve_key_inputs(access, assignments, func.params)
        if key_inputs is None:
            state.results.append(
                {
                    "status": STATUS_UNRESOLVABLE,
                    "severity": SEVERITY_ERROR,
                    "file": func.file,
                    "line": access.line,
                    "function": func.name,
                    "cache": access.var,
                    "key_expression": access.key_expr,
                    "hit_polarity": access.polarity,
                    "reason": reason,
                    "verification_inputs_seen": sorted(consumed),
                    "evidence": {
                        "hit": access.text,
                        "verification_calls": verifier_evidence,
                    },
                }
            )
            continue

        omitted = sorted(consumed - key_inputs)
        if omitted:
            state.results.append(
                {
                    "status": STATUS_UNDERBOUND,
                    "severity": SEVERITY_HIGH,
                    "file": func.file,
                    "line": access.line,
                    "function": func.name,
                    "cache": access.var,
                    "key_expression": access.key_expr,
                    "hit_polarity": access.polarity,
                    "key_inputs": sorted(key_inputs),
                    "verification_inputs_seen": sorted(consumed),
                    "omitted_in_scope_inputs": omitted,
                    "why": (
                        f"Positive cache `{access.var}` returns success while its key omits "
                        f"verification input(s) {', '.join(omitted)}, so a result can be reused "
                        "for inputs that were never part of the cached decision."
                    ),
                    "evidence": {
                        "hit": access.text,
                        "verification_calls": verifier_evidence,
                    },
                }
            )


def iter_solidity_files(paths: Sequence[str]) -> List[str]:
    files: List[str] = []
    for raw in paths:
        path = os.path.abspath(raw)
        if os.path.isfile(path):
            if path.endswith(".sol"):
                files.append(path)
            continue
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "out", "cache", "artifacts"}]
                for name in names:
                    if name.endswith(".sol"):
                        files.append(os.path.join(root, name))
    return sorted(set(files))


def analyze_paths(paths: Sequence[str]) -> AnalysisState:
    state = AnalysisState()
    files = iter_solidity_files(paths)
    state.files_scanned = files
    for path in files:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                source = handle.read()
        except OSError as exc:
            state.results.append(
                {
                    "status": STATUS_UNRESOLVABLE,
                    "severity": SEVERITY_ERROR,
                    "file": path,
                    "line": 1,
                    "function": None,
                    "reason": f"could not read file: {exc}",
                }
            )
            continue
        stripped = strip_comments_preserve_lines(source)
        for func in extract_functions(stripped, path):
            analyze_function(func, state)
    if not files:
        state.results.append(
            {
                "status": STATUS_NO_FILES,
                "severity": SEVERITY_ERROR,
                "file": None,
                "line": None,
                "function": None,
                "reason": "no .sol files were scanned",
            }
        )
    elif state.candidate_functions_examined == 0:
        state.results.append(
            {
                "status": STATUS_NO_CANDIDATES,
                "severity": SEVERITY_INFO,
                "file": None,
                "line": None,
                "function": None,
                "reason": "Solidity files were scanned, but no verification cache/replay candidates were matched",
            }
        )
    return state


def status_counts(results: Sequence[dict]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for result in results:
        counts[result["status"]] = counts.get(result["status"], 0) + 1
    return dict(sorted(counts.items()))


def build_summary(state: AnalysisState) -> dict:
    high = sum(1 for item in state.results if item.get("severity") == SEVERITY_HIGH)
    errors = sum(1 for item in state.results if item.get("severity") == SEVERITY_ERROR)
    return {
        "tool": TOOL,
        "files_scanned": len(state.files_scanned),
        "candidate_functions_examined": state.candidate_functions_examined,
        "finding_count": high,
        "error_count": errors,
        "status_counts": status_counts(state.results),
    }


def build_output(state: AnalysisState) -> dict:
    summary = build_summary(state)
    if summary["error_count"]:
        status = STATUS_NO_FILES if not state.files_scanned else "ERRORS_PRESENT"
    elif summary["finding_count"]:
        status = "FINDINGS_PRESENT"
    elif summary["candidate_functions_examined"] == 0:
        status = STATUS_NO_CANDIDATES
    else:
        status = "SOURCES_CHECKED"
    return {
        "schema": SCHEMA,
        "detector": TOOL,
        "status": status,
        "summary": summary,
        "files": state.files_scanned,
        "findings": [item for item in state.results if item.get("severity") == SEVERITY_HIGH],
        "errors": [item.get("reason", item["status"]) for item in state.results if item.get("severity") == SEVERITY_ERROR],
        "results": state.results,
    }


def render_human(output: dict) -> str:
    lines = [
        f"{TOOL}: {output['status']}",
        f"files_scanned: {output['summary']['files_scanned']}",
        f"findings: {output['summary']['finding_count']}",
        f"errors: {output['summary']['error_count']}",
    ]
    for item in output["results"]:
        location = item.get("file") or "<none>"
        if item.get("line"):
            location = f"{location}:{item['line']}"
        omitted = ""
        if item.get("omitted_in_scope_inputs"):
            omitted = " omitted=" + ",".join(item["omitted_in_scope_inputs"])
        reason = item.get("reason", "")
        lines.append(
            f"{item['severity']} {item['status']} {location} "
            f"function={item.get('function') or '<none>'}{omitted} {reason}".rstrip()
        )
    return "\n".join(lines)


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Detect verification cache key underbinding in Solidity")
    parser.add_argument("--human", action="store_true", help="emit human-readable result lines instead of JSON")
    parser.add_argument("--enforce", action="store_true", help="exit 1 on HIGH or ERROR statuses")
    parser.add_argument("paths", nargs="+", help="Solidity files or directories to scan")
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    state = analyze_paths(args.paths)
    output = build_output(state)
    for typed_path in args.paths:
        output = display_paths(output, os.path.abspath(os.path.expanduser(typed_path)), typed_path)
    print(render_human(output) if args.human else json.dumps(output, indent=2, sort_keys=True))
    summary = output["summary"]
    if not state.files_scanned:
        return 2
    if args.enforce and (summary["finding_count"] > 0 or summary["error_count"] > 0):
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
