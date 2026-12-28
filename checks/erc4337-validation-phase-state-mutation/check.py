#!/usr/bin/env python3
"""Read-only ERC-4337 validation-phase state mutation detector."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple


VALIDATION_ENTRYPOINTS = {"validateUserOp", "validatePaymasterUserOp"}
FAIL_SEVERITIES = {"HIGH", "CRITICAL"}
MAX_DEPTH = 24

KEYWORDS = {
    "if",
    "for",
    "while",
    "do",
    "switch",
    "return",
    "returns",
    "require",
    "assert",
    "revert",
    "emit",
    "new",
    "delete",
    "unchecked",
    "assembly",
    "abi",
    "super",
    "this",
    "type",
    "mapping",
    "modifier",
    "function",
    "constructor",
    "fallback",
    "receive",
}

USEROP_FIELDS = {"callData", "signature", "paymasterAndData"}
TOKEN_RECEIVER_RE = re.compile(
    r"\b(?:I?ERC20|I?ERC721|I?ERC1155|SafeERC20)\s*\("
    r"|(?:^|[^A-Za-z0-9_])(?:token|asset|coin|nft|erc20|erc721|erc1155)[A-Za-z0-9_]*$",
    re.IGNORECASE,
)
TOKEN_CALLS = {"approve", "increaseAllowance", "setApprovalForAll", "transfer", "transferFrom"}
APPROVAL_CALLS = {"approve", "increaseAllowance", "setApprovalForAll"}
VALUE_CALLS = {"transfer", "transferFrom"}
ALLOWANCE_APPROVAL_LHS_RE = re.compile(
    # Standard approval and approved fragments already cover common ERC-721 and ERC-1155 slots.
    r"\b[A-Za-z_][A-Za-z0-9_.$]*(?:allowance|allowances|approval|approvals|approved|isApprovedForAll)[A-Za-z0-9_.$]*(?:\s*\[[^\n;=]*\])+",
    re.IGNORECASE,
)
BENIGN_APPROVAL_NAME_RE = re.compile(
    r"(nonce|nonces|digest|hash|signature|sig|validation|validated|last|seen|bookkeep|bookkeeping)",
    re.IGNORECASE,
)
LOW_LEVEL_CALL_RE = re.compile(
    r"(?P<target>[A-Za-z_][A-Za-z0-9_.$]*(?:\s*\([^;\n{}]*\))?)\s*\.\s*(?P<kind>call|delegatecall)\s*(?:\{[^{};]*\})?\s*\(",
    re.DOTALL,
)
ASSIGN_RE = re.compile(r"\b(?P<lhs>[A-Za-z_][A-Za-z0-9_]*)\b\s*=(?P<rhs>[^;]+);")
VAR_DECL_ASSIGN_RE = re.compile(
    r"\b(?:address|bytes|bytes\d*|uint\d*|int\d*|bool|string|PackedUserOperation|UserOperation|IPaymaster|IERC20|IERC721|IERC1155|I[A-Za-z0-9_]+|[A-Z][A-Za-z0-9_]*)"
    r"(?:\s+(?:memory|calldata|storage|payable))*\s+(?P<lhs>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<rhs>[^;]+);"
)


class DetectionError(Exception):
    """User-facing input or report error."""


@dataclass
class Unit:
    kind: str
    name: str
    params: List[str]
    header: str
    body: str
    file: str
    line: int
    modifiers: List[str] = field(default_factory=list)

    @property
    def node_id(self) -> str:
        if self.kind == "modifier":
            return f"modifier:{self.name}"
        return self.name


@dataclass
class CallEdge:
    target: str
    arg_text: str


def strip_comments_and_strings(source: str) -> str:
    """Replace comments and strings with spaces while preserving offsets."""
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
            elif ch == "/" and nxt == "*":
                out.extend("  ")
                i += 2
                state = "block_comment"
            elif ch in {"'", '"'}:
                quote = ch
                out.append(" ")
                i += 1
                state = "string"
            else:
                out.append(ch)
                i += 1
        elif state == "line_comment":
            if ch == "\n":
                out.append("\n")
                state = "code"
            else:
                out.append(" ")
            i += 1
        elif state == "block_comment":
            if ch == "*" and nxt == "/":
                out.extend("  ")
                i += 2
                state = "code"
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
        else:
            if ch == "\\" and i + 1 < n:
                out.extend("  ")
                i += 2
            elif ch == quote:
                out.append(" ")
                i += 1
                state = "code"
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
    return "".join(out)


def find_matching(text: str, open_index: int, opener: str, closer: str) -> int:
    depth = 0
    for idx in range(open_index, len(text)):
        if text[idx] == opener:
            depth += 1
        elif text[idx] == closer:
            depth -= 1
            if depth == 0:
                return idx
    return -1


def split_args(arg_text: str) -> List[str]:
    args: List[str] = []
    start = 0
    depth = 0
    for idx, ch in enumerate(arg_text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            args.append(arg_text[start:idx].strip())
            start = idx + 1
    tail = arg_text[start:].strip()
    if tail:
        args.append(tail)
    return args


def parse_params(param_text: str) -> List[str]:
    params: List[str] = []
    for raw in split_args(param_text):
        identifiers = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", raw)
        identifiers = [
            ident
            for ident in identifiers
            if ident
            not in {
                "memory",
                "calldata",
                "storage",
                "indexed",
                "payable",
                "address",
                "uint",
                "uint256",
                "uint192",
                "uint160",
                "uint64",
                "uint32",
                "bytes",
                "bytes32",
                "bool",
                "string",
            }
        ]
        if len(identifiers) >= 2:
            params.append(identifiers[-1])
        elif identifiers:
            params.append(identifiers[-1])
    return params


def parse_units(path: Path) -> List[Unit]:
    source = path.read_text(encoding="utf-8", errors="replace")
    code = strip_comments_and_strings(source)
    units: List[Unit] = []
    pattern = re.compile(r"\b(?P<kind>function|modifier)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(")
    pos = 0
    while True:
        match = pattern.search(code, pos)
        if not match:
            break
        kind = match.group("kind")
        name = match.group("name")
        open_paren = code.find("(", match.end() - 1)
        close_paren = find_matching(code, open_paren, "(", ")")
        if close_paren == -1:
            pos = match.end()
            continue
        brace = code.find("{", close_paren)
        semicolon = code.find(";", close_paren)
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            pos = close_paren + 1
            continue
        end_brace = find_matching(code, brace, "{", "}")
        if end_brace == -1:
            pos = brace + 1
            continue
        header = code[match.start() : brace]
        body = code[brace + 1 : end_brace]
        original_body = source[brace + 1 : end_brace]
        params = parse_params(code[open_paren + 1 : close_paren])
        line = source.count("\n", 0, match.start()) + 1
        units.append(
            Unit(
                kind=kind,
                name=name,
                params=params,
                header=header,
                body=body,
                file=str(path),
                line=line,
            )
        )
        # Keep comments/strings stripped, but retain original spacing for snippets.
        units[-1].body = original_body.translate(str.maketrans({}))
        units[-1].body = strip_comments_and_strings(units[-1].body)
        pos = end_brace + 1
    modifier_names = {unit.name for unit in units if unit.kind == "modifier"}
    for unit in units:
        if unit.kind != "function":
            continue
        close_paren = find_matching(unit.header, unit.header.find("("), "(", ")")
        tail = unit.header[close_paren + 1 :] if close_paren != -1 else unit.header
        unit.modifiers = [name for name in modifier_names if re.search(rf"\b{re.escape(name)}\b", tail)]
    return units


def normalize_report_path(raw_path: str) -> Path:
    report_path = Path(raw_path).expanduser().resolve()
    if report_path.exists() and report_path.is_dir():
        raise DetectionError("--report must be a file path")
    return report_path


def write_report(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")


def collect_solidity_files(paths: Sequence[str]) -> List[Path]:
    files: List[Path] = []
    for raw in paths:
        path = Path(raw).expanduser()
        if not path.exists():
            raise DetectionError(f"input path does not exist: {raw}")
        if path.is_dir():
            files.extend(sorted(p for p in path.rglob("*.sol") if p.is_file()))
        elif path.is_file() and path.suffix == ".sol":
            files.append(path)
        else:
            raise DetectionError(f"input must be a Solidity file or directory: {raw}")
    deduped: List[Path] = []
    seen: Set[str] = set()
    for path in files:
        key = str(path.resolve())
        if key not in seen:
            seen.add(key)
            deduped.append(path)
    return deduped


def function_indexes(units: Sequence[Unit]) -> Tuple[Dict[str, List[Unit]], Dict[str, Unit]]:
    functions: Dict[str, List[Unit]] = {}
    modifiers: Dict[str, Unit] = {}
    for unit in units:
        if unit.kind == "function":
            functions.setdefault(unit.name, []).append(unit)
        elif unit.kind == "modifier":
            modifiers[unit.name] = unit
    return functions, modifiers


def find_call_edges(body: str, known_names: Set[str]) -> List[CallEdge]:
    edges: List[CallEdge] = []
    for match in re.finditer(r"(?<![\w.])([A-Za-z_][A-Za-z0-9_]*)\s*\(", body):
        name = match.group(1)
        if name in KEYWORDS or name not in known_names:
            continue
        open_paren = body.find("(", match.end() - 1)
        close_paren = find_matching(body, open_paren, "(", ")")
        if close_paren == -1:
            arg_text = ""
        else:
            arg_text = body[open_paren + 1 : close_paren]
        edges.append(CallEdge(target=name, arg_text=arg_text))
    return edges


def userop_param_names(unit: Unit) -> Set[str]:
    names: Set[str] = set()
    for param in unit.params:
        if re.search(r"user\s*op|userop|op$", param, re.IGNORECASE):
            names.add(param)
    if unit.name in VALIDATION_ENTRYPOINTS and unit.params:
        names.add(unit.params[0])
    return names


def expression_uses_tainted_userop_field(expr: str, tainted: Set[str]) -> bool:
    for name in tainted:
        for field_name in USEROP_FIELDS:
            if re.search(rf"\b{re.escape(name)}\s*\.\s*{field_name}\b", expr):
                return True
    return False


def expression_uses_tainted(expr: str, tainted: Set[str]) -> bool:
    return any(re.search(rf"\b{re.escape(name)}\b", expr) for name in tainted)


def infer_tainted_names(body: str, initial: Set[str]) -> Set[str]:
    tainted = set(initial)
    changed = True
    while changed:
        changed = False
        for pattern in (VAR_DECL_ASSIGN_RE, ASSIGN_RE):
            for match in pattern.finditer(body):
                lhs = match.group("lhs")
                rhs = match.group("rhs")
                if lhs in tainted:
                    continue
                if expression_uses_tainted_userop_field(rhs, tainted) or expression_uses_tainted(rhs, tainted):
                    tainted.add(lhs)
                    changed = True
    return tainted


def line_for_offset(body: str, offset: int, unit: Unit) -> int:
    return unit.line + body.count("\n", 0, max(0, offset))


def receiver_looks_token(expr: str) -> bool:
    compact = re.sub(r"\s+", "", expr)
    if re.search(r"\b(?:I?ERC20|I?ERC721|I?ERC1155|SafeERC20)\s*\(", expr, re.IGNORECASE):
        return True
    tail = compact.split(".")[-1]
    return bool(re.search(r"(token|asset|coin|nft|erc20|erc721|erc1155)", tail, re.IGNORECASE))


def compact_snippet(text: str, limit: int = 160) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def mutation_findings(unit: Unit, entrypoint: str, callpath: Sequence[str], tainted_userop: Set[str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    body = unit.body
    tainted = infer_tainted_names(body, tainted_userop)

    member_call_re = re.compile(
        r"(?P<receiver>(?:[A-Za-z_][A-Za-z0-9_.$]*|[A-Za-z_][A-Za-z0-9_.$]*\s*\([^;\n{}]*\)))\s*\.\s*(?P<call>approve|increaseAllowance|setApprovalForAll|transferFrom|transfer)\s*\(",
        re.IGNORECASE | re.DOTALL,
    )
    for match in member_call_re.finditer(body):
        call = match.group("call")
        receiver = match.group("receiver")
        if call in VALUE_CALLS and not receiver_looks_token(receiver):
            continue
        if call in APPROVAL_CALLS and not receiver_looks_token(receiver):
            # Direct token-style approvals are high signal; skip unrelated approval
            # helpers unless the receiver is token-shaped or interface-cast.
            continue
        findings.append(
            {
                "entrypoint": entrypoint,
                "reached_mutation": f"ERC token {call} call",
                "callpath": list(callpath),
                "severity": "HIGH",
                "file": unit.file,
                "line": line_for_offset(body, match.start(), unit),
                "evidence": compact_snippet(match.group(0)),
            }
        )

    for match in re.finditer(r"(?<![\w.])(?P<call>approve|increaseAllowance|setApprovalForAll|transferFrom|transfer)\s*\(", body):
        call = match.group("call")
        prefix = body[max(0, match.start() - 16) : match.start()]
        if re.search(r"\bfunction\s+$", prefix):
            continue
        findings.append(
            {
                "entrypoint": entrypoint,
                "reached_mutation": f"direct {call} call in validation path",
                "callpath": list(callpath),
                "severity": "HIGH",
                "file": unit.file,
                "line": line_for_offset(body, match.start(), unit),
                "evidence": compact_snippet(match.group(0)),
            }
        )

    for match in re.finditer(r"(?P<lhs>[^;\n{}]+?)\s*(?:=|\+=|-=|\|=|&=)\s*[^;]+;", body):
        lhs = match.group("lhs").strip()
        if not ALLOWANCE_APPROVAL_LHS_RE.search(lhs):
            continue
        if BENIGN_APPROVAL_NAME_RE.search(lhs):
            continue
        findings.append(
            {
                "entrypoint": entrypoint,
                "reached_mutation": "allowance/approval storage assignment",
                "callpath": list(callpath),
                "severity": "HIGH",
                "file": unit.file,
                "line": line_for_offset(body, match.start(), unit),
                "evidence": compact_snippet(match.group(0)),
            }
        )

    for match in re.finditer(r"\bsstore\s*\((?P<slot>[^,\n;]+)", body, re.IGNORECASE):
        slot = match.group("slot")
        # Approval-shaped slot names are sufficient without matching unrelated role labels.
        if re.search(r"(allowance|approval|approved)", slot, re.IGNORECASE) and not BENIGN_APPROVAL_NAME_RE.search(slot):
            findings.append(
                {
                    "entrypoint": entrypoint,
                    "reached_mutation": "allowance/approval-shaped assembly sstore",
                    "callpath": list(callpath),
                    "severity": "HIGH",
                    "file": unit.file,
                    "line": line_for_offset(body, match.start(), unit),
                    "evidence": compact_snippet(match.group(0)),
                }
            )

    for match in LOW_LEVEL_CALL_RE.finditer(body):
        target = match.group("target")
        kind = match.group("kind")
        if not expression_uses_tainted_userop_field(target, tainted) and not expression_uses_tainted(target, tainted):
            continue
        findings.append(
            {
                "entrypoint": entrypoint,
                "reached_mutation": f"userOp-derived low-level {kind} target",
                "callpath": list(callpath),
                "severity": "HIGH",
                "file": unit.file,
                "line": line_for_offset(body, match.start(), unit),
                "evidence": compact_snippet(match.group(0)),
            }
        )

    for finding in findings:
        finding["why"] = (
            f"Validation entry point `{entrypoint}` reaches {finding['reached_mutation']}, so an "
            "ERC-4337 validation preflight can persist token authority or value-moving effects."
        )
    return findings


def tainted_params_for_call(callee: Unit, arg_text: str, caller_tainted: Set[str]) -> Set[str]:
    args = split_args(arg_text)
    tainted: Set[str] = set()
    for idx, arg in enumerate(args):
        if idx >= len(callee.params):
            break
        if expression_uses_tainted_userop_field(arg, caller_tainted) or expression_uses_tainted(arg, caller_tainted):
            tainted.add(callee.params[idx])
    return tainted


def analyze_file(path: Path) -> List[Dict[str, Any]]:
    units = parse_units(path)
    functions, modifiers = function_indexes(units)
    known_function_names = set(functions)
    findings: List[Dict[str, Any]] = []
    roots = [unit for unit in units if unit.kind == "function" and unit.name in VALIDATION_ENTRYPOINTS]

    def visit(unit: Unit, entrypoint: str, callpath: List[str], inherited_taint: Set[str], seen: Set[Tuple[str, Tuple[str, ...]]]) -> None:
        if len(callpath) > MAX_DEPTH:
            return
        tainted = infer_tainted_names(unit.body, inherited_taint | userop_param_names(unit))
        state_key = (f"{unit.file}:{unit.line}:{unit.node_id}", tuple(sorted(tainted)))
        if state_key in seen:
            return
        next_seen = set(seen)
        next_seen.add(state_key)
        findings.extend(mutation_findings(unit, entrypoint, callpath, tainted))

        for modifier_name in unit.modifiers:
            modifier = modifiers.get(modifier_name)
            if modifier:
                visit(modifier, entrypoint, [*callpath, f"modifier:{modifier.name}"], tainted, next_seen)

        for edge in find_call_edges(unit.body, known_function_names):
            for callee in functions.get(edge.target, []):
                callee_taint = tainted_params_for_call(callee, edge.arg_text, tainted)
                visit(callee, entrypoint, [*callpath, callee.name], callee_taint, next_seen)

    for root in roots:
        visit(root, root.name, [root.name], userop_param_names(root), set())
    return findings


def build_payload(paths: Sequence[str]) -> Dict[str, Any]:
    solidity_files = collect_solidity_files(paths)
    findings: List[Dict[str, Any]] = []
    for path in solidity_files:
        findings.extend(analyze_file(path))
    findings.sort(key=lambda item: (item.get("file", ""), item.get("line", 0), item.get("entrypoint", ""), item.get("reached_mutation", "")))
    highest = "NONE"
    if any(f.get("severity") == "CRITICAL" for f in findings):
        highest = "CRITICAL"
    elif any(f.get("severity") == "HIGH" for f in findings):
        highest = "HIGH"
    errors = [] if solidity_files else ["no Solidity files found"]
    return {
        "schema": "openwatch.findings.v1",
        "vuln_class": "erc4337-validation-phase-state-mutation",
        "status": "error" if errors else ("review" if findings else "pass"),
        "highest_severity": highest,
        "files_scanned": [str(path) for path in solidity_files],
        "findings": findings,
        "errors": errors,
    }


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Detect ERC-4337 validation-phase value/approval mutations.")
    parser.add_argument("paths", nargs="+", help="Solidity file(s) or directory/directories to scan")
    parser.add_argument("--report", help="Optional JSON report path")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        args = parse_args(argv)
        report_path = normalize_report_path(args.report) if args.report else None
        payload = build_payload(args.paths)
        print(json.dumps(payload, indent=2, sort_keys=True))
        if report_path:
            write_report(report_path, payload)
        if payload["status"] == "error":
            return 2
        if any(f.get("severity") in FAIL_SEVERITIES for f in payload["findings"]):
            return 1
        return 0
    except DetectionError as exc:
        print(json.dumps({"schema": "openwatch.findings.v1", "status": "error", "findings": [], "errors": [str(exc)]}, indent=2, sort_keys=True))
        return 2
    except OSError as exc:
        print(json.dumps({"schema": "openwatch.findings.v1", "status": "error", "findings": [], "errors": [str(exc)]}, indent=2, sort_keys=True))
        return 2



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
