#!/usr/bin/env python3
"""Stdlib-only heuristic detector for proof-success custody binding bugs."""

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
from pathlib import Path
from typing import Dict, Iterable, List, Tuple


CHECK_DIR = Path(__file__).resolve().parent
HEURISTICS_PATH = CHECK_DIR / "heuristics.yml"
REFERENCES_DIR = CHECK_DIR / "references"


def parse_simple_yaml(path: Path) -> Dict[str, object]:
    """Parse the small YAML subset used by heuristics.yml without PyYAML."""
    root: Dict[str, object] = {}
    stack: List[Tuple[int, object]] = [(-1, root)]

    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()

        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if line.startswith("- "):
            item = line[2:].strip().strip('"').strip("'")
            if isinstance(parent, list):
                parent.append(item)
            continue

        if ":" in line:
            key, value = line.split(":", 1)
            key = key.strip()
            value = value.strip()
            if value:
                parsed: object = value.strip('"').strip("'")
            else:
                parsed = []
            if isinstance(parent, dict):
                parent[key] = parsed
            if value:
                continue
            stack.append((indent, parsed))

    return root


def flatten_strings(value: object) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out: List[str] = []
        for item in value:
            out.extend(flatten_strings(item))
        return out
    if isinstance(value, dict):
        out = []
        for item in value.values():
            out.extend(flatten_strings(item))
        return out
    return []


def collect_solidity_files(target: Path) -> List[Path]:
    if target.is_file() and target.suffix == ".sol":
        return [target]
    if target.is_dir():
        return sorted(p for p in target.rglob("*.sol") if p.is_file())
    return []


def line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


FUNCTION_RE = re.compile(
    r"function\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\((?P<params>.*?)\)"
    r"(?P<header>[^{;]*)\{",
    re.DOTALL,
)


def find_matching_brace(text: str, open_index: int) -> int:
    depth = 0
    for i in range(open_index, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(text)


def iter_functions(text: str) -> Iterable[Dict[str, object]]:
    for match in FUNCTION_RE.finditer(text):
        body_start = text.find("{", match.end() - 1)
        body_end = find_matching_brace(text, body_start)
        yield {
            "name": match.group("name"),
            "params": match.group("params"),
            "header": match.group("header"),
            "start": match.start(),
            "body_start": body_start,
            "end": body_end,
            "text": text[match.start():body_end],
        }


def split_args(args: str) -> List[str]:
    parts: List[str] = []
    current: List[str] = []
    depth = 0
    for ch in args:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    if current:
        parts.append("".join(current).strip())
    return parts


def find_sink_calls(function_text: str, sink_terms: List[str]) -> List[Tuple[str, int, str, List[str]]]:
    calls: List[Tuple[str, int, str, List[str]]] = []
    sink_names = set()
    for term in sink_terms:
        cleaned = term.replace(".", "").replace("(", "").replace("{value", "").strip()
        if cleaned:
            sink_names.add(cleaned)
    sink_names.update({"withdraw", "_withdraw", "claim", "release", "_mint", "safeTransfer", "safeTransferFrom", "transfer"})

    for name in sorted(sink_names, key=len, reverse=True):
        pattern = re.compile(r"(?P<prefix>(?:[A-Za-z_][A-Za-z0-9_]*\.)?)" + re.escape(name) + r"\s*\(")
        for match in pattern.finditer(function_text):
            before = function_text[max(0, match.start() - 16):match.start()]
            if re.search(r"function\s+$", before):
                continue
            args_start = match.end()
            close = find_call_close(function_text, args_start - 1)
            if close == -1:
                continue
            args = split_args(function_text[args_start:close])
            snippet = function_text[match.start(): min(close + 1, match.start() + 180)]
            calls.append((name, match.start(), snippet, args))

    for match in re.finditer(r"\.call\s*\{\s*value\s*:", function_text):
        close = find_call_close(function_text, match.end())
        snippet = function_text[match.start(): min(close + 1 if close != -1 else match.end() + 80, match.start() + 180)]
        calls.append(("call{value", match.start(), snippet, []))

    return sorted(calls, key=lambda item: item[1])


def find_call_close(text: str, open_index: int) -> int:
    open_pos = text.find("(", open_index)
    if open_pos == -1:
        return -1
    depth = 0
    for i in range(open_pos, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def has_any(text: str, patterns: Iterable[str]) -> bool:
    low = text.lower()
    return any(p.lower() in low for p in patterns)


def recipient_candidates(call_name: str, args: List[str]) -> List[str]:
    if not args:
        return []
    if call_name in {"safeTransfer", "transfer", "withdraw", "_withdraw", "claim", "release", "_mint"}:
        return [args[0]] + args[1:2]
    if call_name == "safeTransferFrom":
        return args[:2]
    return args[:2]


def extract_local_sources(function_text: str, variable: str) -> List[str]:
    if not variable or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", variable):
        return []
    pattern = re.compile(
        r"(?:address|uint256|bytes32|var|[A-Za-z_][A-Za-z0-9_]*(?:\s+storage|\s+memory)?)\s+"
        + re.escape(variable)
        + r"\s*=\s*(?P<expr>[^;]+);"
    )
    return [m.group("expr").strip() for m in pattern.finditer(function_text)]


def analyze_file(path: Path, heuristics: Dict[str, object]) -> List[Dict[str, object]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    sinks = flatten_strings(heuristics.get("value_releasing_sinks", []))
    proof_gates = flatten_strings(heuristics.get("proof_success_gates", []))
    taint_sources = flatten_strings(heuristics.get("tainted_recipient_sources", []))
    stored_patterns = flatten_strings(heuristics.get("stored_binding_patterns", []))
    escape_keywords = flatten_strings(heuristics.get("escape_hatch_focus", {}))
    auth_keywords = ["onlyOwner", "onlyProvider", "onlyRole", "require(msg.sender", "ecrecover", "SignatureChecker"]

    findings: List[Dict[str, object]] = []
    for fn in iter_functions(text):
        function_text = str(fn["text"])
        fn_name = str(fn["name"])
        fn_start = int(fn["start"])
        header = str(fn["header"])
        params = str(fn["params"])
        sink_calls = find_sink_calls(function_text, sinks)
        if not sink_calls:
            continue

        proof_gate = has_any(function_text, proof_gates)
        escape_focus = has_any(fn_name + " " + function_text[:300], escape_keywords)
        auth_gate = has_any(header + " " + function_text, auth_keywords)
        assembly_mload = bool(re.search(r"assembly\s*\{[^}]*mload\s*\(", function_text, re.DOTALL))
        stored_binding_anywhere = has_any(function_text, stored_patterns)

        for call_name, rel_index, snippet, args in sink_calls:
            candidates = recipient_candidates(call_name, args)
            candidate_text = " ".join(candidates)
            local_sources: List[str] = []
            for candidate in candidates:
                local_sources.extend(extract_local_sources(function_text[:rel_index], candidate))
            source_text = " ".join([candidate_text] + local_sources + [params])
            tainted = has_any(source_text, taint_sources) or assembly_mload
            stored_on_path = has_any(source_text, stored_patterns) or (
                stored_binding_anywhere and has_any(candidate_text, [".owner", ".recipient", "owner", "recipient"])
            )

            if stored_on_path:
                continue

            if proof_gate and tainted and not auth_gate:
                severity = "gate-blocking"
                confidence = "high" if assembly_mload or "proof" in source_text.lower() else "medium"
            elif (proof_gate or escape_focus) and (tainted or assembly_mload):
                severity = "advisory"
                confidence = "medium"
            else:
                continue

            findings.append(
                {
                    "id": "PSCBA-001",
                    "title": "Proof success is not bound to stored payout recipient",
                    "severity": severity,
                    "confidence": confidence,
                    "file": str(path),
                    "line": line_number(text, fn_start + rel_index),
                    "function": fn_name,
                    "sink": call_name,
                    "snippet": " ".join(snippet.split()),
                    "evidence": {
                        "proof_or_verifier_gate": proof_gate,
                        "recipient_tainted_by_proof_or_calldata": tainted,
                        "inline_assembly_mload": assembly_mload,
                        "stored_recipient_binding_seen": stored_on_path,
                        "owner_provider_signature_auth_seen": auth_gate,
                        "escape_hatch_focus": escape_focus,
                    },
                    "review_question": (
                        "Can an attacker provide a valid/accepted proof while choosing the sink recipient, "
                        "with no stored deposit/claim owner binding?"
                    ),
                    "recommendation": (
                        "Bind the payout recipient to stored custody state such as deposits[claimId].owner or "
                        "claims[claimId].recipient; proof success should prove amount/existence, not choose recipient."
                    ),
                }
            )

    return findings


def scan(target: Path) -> Dict[str, object]:
    heuristics = parse_simple_yaml(HEURISTICS_PATH)
    files = collect_solidity_files(target)
    findings: List[Dict[str, object]] = []
    for file_path in files:
        findings.extend(analyze_file(file_path, heuristics))
    gate_blocking = any(f["severity"] == "gate-blocking" for f in findings)
    errors = [] if files else ["no Solidity files found"]
    return {
        "schema": "openwatch.findings.v1",
        "tool": "proof-success-custody-binding-audit",
        "target": str(target),
        "status": "error" if errors else ("FAIL" if gate_blocking else ("ADVISORY" if findings else "PASS")),
        "gate_blocking": gate_blocking,
        "finding_count": len(findings),
        "findings": findings,
        "errors": errors,
    }


def self_test() -> int:
    vulnerable = REFERENCES_DIR / "vulnerable-escape-hatch.sol"
    positive = REFERENCES_DIR / "positive-recipient-binding.sol"
    vulnerable_result = scan(vulnerable)
    positive_result = scan(positive)
    vulnerable_ok = vulnerable_result["gate_blocking"] and vulnerable_result["finding_count"] >= 1
    positive_ok = (not positive_result["gate_blocking"]) and positive_result["finding_count"] == 0
    summary = {
        "self_test": "PASS" if vulnerable_ok and positive_ok else "FAIL",
        "vulnerable_fixture": {
            "path": str(vulnerable),
            "expected": "gate-blocking finding",
            "status": vulnerable_result["status"],
            "finding_count": vulnerable_result["finding_count"],
        },
        "positive_fixture": {
            "path": str(positive),
            "expected": "clean",
            "status": positive_result["status"],
            "finding_count": positive_result["finding_count"],
        },
    }
    print(json.dumps(summary, indent=2))
    return 0 if vulnerable_ok and positive_ok else 1


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description="Detect proof-success custody recipient binding bugs in Solidity.")
    parser.add_argument("target", nargs="?", help="Solidity file or directory to scan")
    parser.add_argument("--self-test", action="store_true", help="Run detector against bundled fixtures")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()
    if not args.target:
        parser.error("target is required unless --self-test is used")
    target = Path(args.target).resolve()
    result = display_paths(scan(target), target, args.target)
    print(json.dumps(result, indent=2))
    return 2 if result["gate_blocking"] or result["errors"] else 0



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
