#!/usr/bin/env python3
"""Detect callback-reachable shared-account delta netting patterns in v4 hooks.

The scanner is intentionally read-only and stdlib-only. It uses a lightweight
Solidity function index rather than a full parser, then walks direct
intra-contract calls from known v4 hook callbacks.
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
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


SKIP_DIRS = {"lib", "node_modules", "out", "cache"}

CALLBACKS = {
    "beforeSwap",
    "afterSwap",
    "beforeAddLiquidity",
    "afterAddLiquidity",
    "beforeRemoveLiquidity",
    "afterRemoveLiquidity",
    "beforeDonate",
    "afterDonate",
    "unlockCallback",
}

SWAP_CALLBACKS = {"beforeSwap", "afterSwap"}

FULL_CREDIT_ACTIONS = (
    "TAKE_PAIR",
    "CLOSE_CURRENCY",
    "CLEAR_OR_TAKE",
    "SWEEP",
    "SETTLE_PAIR",
)

EXACT_ACTIONS = ("TAKE", "SETTLE")

CONTRACT_RE = re.compile(
    r"\b(?:abstract\s+)?(?:contract|library|interface)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
FUNCTION_RE = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")

ACCESS_RE = re.compile(
    r"\b("
    r"onlyOwner|onlyKeeper|onlyRole|onlyAdmin|onlyManager|"
    r"onlyGovernance|onlyGovernor|onlyAuthorized|requiresAuth|isAuthorized|"
    r"hasRole|_checkRole|_checkOwner|owner\s*\(\)|keeper|guardian|admin"
    r")\b|"
    r"(?:msg\.sender|_msgSender\s*\(\s*\))\s*(?:==|!=)",
    re.IGNORECASE,
)

POOL_MANAGER_ONLY_RE = re.compile(r"\bonlyPoolManager\b|\bmsg\.sender\s*==\s*address\s*\(\s*poolManager\s*\)")

SETTLEMENT_CALL_RES = (
    re.compile(r"\bmodifyLiquiditiesWithoutUnlock\s*\("),
    re.compile(
        r"\b[A-Za-z_][A-Za-z0-9_]*(?:positionManager|PositionManager|router|Router|posm|pm)"
        r"[A-Za-z0-9_]*\s*\.\s*[A-Za-z_][A-Za-z0-9_]*\s*\("
    ),
)


@dataclass
class FunctionDef:
    contract: str
    index: int
    name: str
    start: int
    body_start: int
    body_end: int
    header: str
    body: str
    source: str
    clean_source: str
    newlines: List[int]

    @property
    def text(self) -> str:
        return self.clean_source[self.start : self.body_end + 1]

    @property
    def signature_and_body(self) -> str:
        return f"{self.header}\n{self.body}"

    @property
    def qualified_name(self) -> str:
        return f"{self.contract}.{self.name}"

    def line_for_offset(self, offset: int) -> int:
        return bisect.bisect_right(self.newlines, offset) + 1

    @property
    def line(self) -> int:
        return self.line_for_offset(self.start)


@dataclass
class ContractDef:
    name: str
    body_start: int
    body_end: int
    functions: List[FunctionDef]


def strip_comments_preserve_strings(source: str) -> str:
    out: List[str] = []
    i = 0
    n = len(source)
    state = "code"
    quote = ""
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if state == "code":
            if ch in ("'", '"'):
                quote = ch
                state = "string"
                out.append(ch)
                i += 1
            elif ch == "/" and nxt == "/":
                state = "line_comment"
                out.append(" ")
                out.append(" ")
                i += 2
            elif ch == "/" and nxt == "*":
                state = "block_comment"
                out.append(" ")
                out.append(" ")
                i += 2
            else:
                out.append(ch)
                i += 1
        elif state == "string":
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
            elif ch == quote:
                state = "code"
                i += 1
            else:
                i += 1
        elif state == "line_comment":
            if ch == "\n":
                out.append("\n")
                state = "code"
            else:
                out.append(" ")
            i += 1
        else:
            if ch == "*" and nxt == "/":
                out.append(" ")
                out.append(" ")
                i += 2
                state = "code"
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
    return "".join(out)


def matching_brace(source: str, open_idx: int) -> Optional[int]:
    depth = 0
    i = open_idx
    n = len(source)
    state = "code"
    quote = ""
    while i < n:
        ch = source[i]
        if state == "code":
            if ch in ("'", '"'):
                quote = ch
                state = "string"
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return i
        else:
            if ch == "\\":
                i += 1
            elif ch == quote:
                state = "code"
        i += 1
    return None


def first_body_delimiter(source: str, start: int) -> Tuple[Optional[int], Optional[str]]:
    i = start
    n = len(source)
    state = "code"
    quote = ""
    while i < n:
        ch = source[i]
        if state == "code":
            if ch in ("'", '"'):
                quote = ch
                state = "string"
            elif ch == "{":
                return i, "{"
            elif ch == ";":
                return i, ";"
        else:
            if ch == "\\":
                i += 1
            elif ch == quote:
                state = "code"
        i += 1
    return None, None


def line_starts(source: str) -> List[int]:
    return [idx for idx, ch in enumerate(source) if ch == "\n"]


def parse_contracts(path: str, source: str) -> List[ContractDef]:
    clean = strip_comments_preserve_strings(source)
    newlines = line_starts(source)
    contracts: List[ContractDef] = []

    for contract_match in CONTRACT_RE.finditer(clean):
        name = contract_match.group(1)
        open_idx = clean.find("{", contract_match.end())
        if open_idx == -1:
            continue
        close_idx = matching_brace(clean, open_idx)
        if close_idx is None:
            continue

        functions: List[FunctionDef] = []
        for fn_match in FUNCTION_RE.finditer(clean, open_idx, close_idx):
            fn_name = fn_match.group(1)
            delimiter_idx, delimiter = first_body_delimiter(clean, fn_match.end())
            if delimiter != "{" or delimiter_idx is None or delimiter_idx > close_idx:
                continue
            body_end = matching_brace(clean, delimiter_idx)
            if body_end is None or body_end > close_idx:
                continue
            header = clean[fn_match.start() : delimiter_idx]
            body = clean[delimiter_idx : body_end + 1]
            functions.append(
                FunctionDef(
                    contract=name,
                    index=len(functions),
                    name=fn_name,
                    start=fn_match.start(),
                    body_start=delimiter_idx,
                    body_end=body_end,
                    header=header,
                    body=body,
                    source=source,
                    clean_source=clean,
                    newlines=newlines,
                )
            )

        contracts.append(ContractDef(name=name, body_start=open_idx, body_end=close_idx, functions=functions))

    return contracts


def token_re(token: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![A-Za-z0-9_]){re.escape(token)}(?![A-Za-z0-9_])")


def has_token(text: str, token: str) -> bool:
    return bool(token_re(token).search(text))


def has_full_credit_action(text: str) -> bool:
    if any(has_token(text, token) for token in FULL_CREDIT_ACTIONS):
        return True
    return has_token(text, "TAKE") and has_token(text, "OPEN_DELTA")


def has_exact_action(text: str) -> bool:
    if has_full_credit_action(text) or has_token(text, "OPEN_DELTA"):
        return False
    return any(has_token(text, token) for token in EXACT_ACTIONS)


def settlement_call_index(text: str) -> Optional[int]:
    positions: List[int] = []
    for pattern in SETTLEMENT_CALL_RES:
        match = pattern.search(text)
        if match:
            positions.append(match.start())
    return min(positions) if positions else None


def visible_access_control(fn: FunctionDef) -> bool:
    text = fn.signature_and_body
    if ACCESS_RE.search(text):
        return True
    # A PoolManager-only callback is still swapper-triggerable through a pool action.
    if POOL_MANAGER_ONLY_RE.search(text) and fn.name == "unlockCallback":
        return True
    return False


def build_call_graph(contract: ContractDef) -> Dict[int, List[int]]:
    by_name: Dict[str, List[int]] = {}
    for fn in contract.functions:
        by_name.setdefault(fn.name, []).append(fn.index)

    graph: Dict[int, List[int]] = {fn.index: [] for fn in contract.functions}
    for fn in contract.functions:
        body = fn.body
        for name, targets in by_name.items():
            direct = re.compile(rf"(?<![A-Za-z0-9_.$]){re.escape(name)}\s*\(")
            via_this = re.compile(rf"\bthis\s*\.\s*{re.escape(name)}\s*\(")
            if direct.search(body) or via_this.search(body):
                for target in targets:
                    graph[fn.index].append(target)
        graph[fn.index] = sorted(set(graph[fn.index]))
    return graph


def reachable_paths(
    contract: ContractDef, graph: Dict[int, List[int]], start: FunctionDef, max_depth: int = 6
) -> Iterable[List[int]]:
    stack: List[Tuple[int, List[int]]] = [(start.index, [start.index])]
    while stack:
        current, path = stack.pop()
        yield path
        if len(path) - 1 >= max_depth:
            continue
        for nxt in reversed(graph.get(current, [])):
            if nxt in path:
                continue
            stack.append((nxt, path + [nxt]))


def helper_context(contract: ContractDef, graph: Dict[int, List[int]], fn_index: int, depth: int = 2) -> str:
    chunks: List[str] = []
    seen: Set[int] = {fn_index}
    frontier: List[Tuple[int, int]] = [(fn_index, 0)]
    while frontier:
        current, current_depth = frontier.pop(0)
        if current_depth >= depth:
            continue
        for nxt in graph.get(current, []):
            if nxt in seen:
                continue
            seen.add(nxt)
            chunks.append(contract.functions[nxt].text)
            frontier.append((nxt, current_depth + 1))
    return "\n".join(chunks)


def source_line(source: str, line: int) -> str:
    lines = source.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def call_chain(contract: ContractDef, path: Sequence[int]) -> List[str]:
    return [contract.functions[idx].qualified_name for idx in path]


def finding_for(
    rule_id: str,
    severity: str,
    path: str,
    fn: FunctionDef,
    local_offset: int,
    chain: Sequence[str],
    message: str,
    escalators: Optional[List[str]] = None,
) -> Dict[str, object]:
    absolute_offset = fn.start + local_offset
    line = fn.line_for_offset(absolute_offset)
    finding: Dict[str, object] = {
        "rule_id": rule_id,
        "severity": severity,
        "file": os.path.abspath(path),
        "line": line,
        "snippet": source_line(fn.source, line),
        "call_chain": list(chain),
        "message": message,
    }
    if escalators:
        finding["escalators"] = escalators
        finding["confidence"] = "high"
    return finding


def scan_source(path: str, source: str) -> List[Dict[str, object]]:
    findings: List[Dict[str, object]] = []
    seen: Set[Tuple[str, str, int]] = set()

    for contract in parse_contracts(path, source):
        if not contract.functions:
            continue
        graph = build_call_graph(contract)
        starts = [fn for fn in contract.functions if fn.name in CALLBACKS]

        for start in starts:
            # Access-controlled unlock callbacks are common for fresh, self-owned
            # unlock flows. Operation callbacks remain foreign-unlock starts.
            if start.name == "unlockCallback" and visible_access_control(start):
                continue

            for path_indices in reachable_paths(contract, graph, start):
                fn = contract.functions[path_indices[-1]]
                call_idx = settlement_call_index(fn.text)
                if call_idx is None:
                    continue

                chain_text = "\n".join(contract.functions[idx].text for idx in path_indices)
                action_context = f"{chain_text}\n{helper_context(contract, graph, fn.index)}"
                chain = call_chain(contract, path_indices)

                if has_full_credit_action(action_context):
                    escalators: List[str] = []
                    starts_from_swap = start.name in SWAP_CALLBACKS
                    if starts_from_swap and not visible_access_control(fn):
                        escalators.append("SDN-003")

                    key = ("SDN-001", os.path.abspath(path), fn.start)
                    if key not in seen:
                        seen.add(key)
                        findings.append(
                            finding_for(
                                "SDN-001",
                                "HIGH",
                                path,
                                fn,
                                call_idx,
                                chain,
                                "Callback-reachable shared-account full-credit/open-delta settlement may net against another participant in the same unlock.",
                                escalators=escalators or None,
                            )
                        )
                elif has_exact_action(action_context):
                    key = ("SDN-002", os.path.abspath(path), fn.start)
                    if key not in seen:
                        seen.add(key)
                        findings.append(
                            finding_for(
                                "SDN-002",
                                "MEDIUM",
                                path,
                                fn,
                                call_idx,
                                chain,
                                "Callback-reachable shared-account exact-amount settlement; review for the same shared-account netting family.",
                            )
                        )

    return findings


def skipped(path: str) -> bool:
    parts = os.path.normpath(path).split(os.sep)
    return any(part in SKIP_DIRS for part in parts)


def collect_solidity_files(inputs: Sequence[str]) -> Tuple[List[str], List[Dict[str, object]]]:
    files: List[str] = []
    errors: List[Dict[str, object]] = []

    if not inputs:
        return files, [input_error("NO_INPUT_PATHS", "", "No input paths were provided.")]

    for raw in inputs:
        path = os.path.abspath(raw)
        if not os.path.exists(path):
            errors.append(input_error("UNREADABLE_INPUT", path, "Input path does not exist."))
            continue
        if skipped(path):
            continue
        if os.path.isdir(path):
            try:
                for root, dirs, names in os.walk(path):
                    dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
                    if skipped(root):
                        continue
                    for name in names:
                        candidate = os.path.join(root, name)
                        if name.endswith(".sol") and not skipped(candidate):
                            files.append(candidate)
            except OSError as exc:
                errors.append(input_error("UNREADABLE_INPUT", path, str(exc)))
        elif os.path.isfile(path):
            if path.endswith(".sol") and not skipped(path):
                files.append(path)
        else:
            errors.append(input_error("UNREADABLE_INPUT", path, "Input path is not a regular file or directory."))

    unique_files = sorted(set(files))
    if not unique_files and not errors:
        errors.append(input_error("NO_SOLIDITY_FILES", "", "no Solidity files found"))
    return unique_files, errors


def input_error(code: str, path: str, message: str) -> Dict[str, object]:
    return {
        "status": "ERROR",
        "code": code,
        "rule_id": "INPUT_ERROR",
        "severity": "ERROR",
        "file": path,
        "line": None,
        "snippet": message,
        "call_chain": [],
    }


def scan_files(files: Sequence[str]) -> List[Dict[str, object]]:
    findings: List[Dict[str, object]] = []
    for path in files:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                source = handle.read()
        except OSError as exc:
            findings.append(input_error("UNREADABLE_INPUT", os.path.abspath(path), str(exc)))
            continue
        findings.extend(scan_source(path, source))
    return findings


def render_human(items: Sequence[Dict[str, object]]) -> str:
    if not items:
        return "No findings."
    lines: List[str] = []
    for item in items:
        if item.get("status") == "ERROR":
            location = item.get("file") or "<input>"
            lines.append(f"ERROR {item.get('code')}: {location}: {item.get('snippet')}")
            continue
        chain = " -> ".join(str(part) for part in item.get("call_chain", []))
        escalators = item.get("escalators")
        suffix = f" escalators={','.join(escalators)}" if isinstance(escalators, list) else ""
        lines.append(
            f"{item.get('severity')} {item.get('rule_id')} {item.get('file')}:{item.get('line')}{suffix}\n"
            f"  chain: {chain}\n"
            f"  code: {item.get('snippet')}"
        )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only detector for Uniswap v4 hook shared-account delta netting paths."
    )
    parser.add_argument("--human", action="store_true", help="print a readable report instead of JSON")
    parser.add_argument("--enforce", action="store_true", help="exit 1 when any HIGH finding is present")
    parser.add_argument("paths", nargs="*", help="Solidity files or directories to scan")
    args = parser.parse_args(argv)

    files, errors = collect_solidity_files(args.paths)
    items = errors + scan_files(files)
    output_errors = [str(item.get("snippet", "input error")) for item in items if item.get("status") == "ERROR"]
    findings = [item for item in items if item.get("status") != "ERROR"]
    status = "error" if output_errors else ("review-needed" if findings else "pass")
    report = {
        "schema": "openwatch.findings.v1",
        "detector": "v4-hook-shared-delta-account-netting-audit",
        "status": status,
        "summary": {"files_scanned": len(files), "findings": len(findings)},
        "findings": findings,
        "errors": output_errors,
    }
    for typed_path in args.paths:
        resolved_path = os.path.abspath(os.path.expanduser(typed_path))
        items = display_paths(items, resolved_path, typed_path)
        report = display_paths(report, resolved_path, typed_path)

    if args.human:
        print(render_human(items))
    else:
        print(json.dumps(report, indent=2, sort_keys=True))

    if output_errors:
        return 2
    if args.enforce and any(item.get("severity") == "HIGH" for item in findings):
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
