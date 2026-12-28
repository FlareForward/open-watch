#!/usr/bin/env python3
"""Read-only Solidity prefilter for unsafe EIP-2612 permit signature verification."""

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


DETECTOR = "permit-signature-verification-audit"
VULN_CLASS = "permit-signature-verification"

COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.M,
)
FUNC_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
RECOVER_ASSIGN_RE = re.compile(
    r"(?:\(\s*(?:address\s+)?(?P<tuple_var>[A-Za-z_][A-Za-z0-9_]*)\s*,[^=]*\)|"
    r"(?:address\s+)?(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*)=\s*"
    r"(?:(?:[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)?(?:tryRecover|recover)\s*\(|ecrecover\s*\()",
    re.I | re.S,
)
RECOVERY_SIGNAL_RE = re.compile(r"\becrecover\s*\(|\b_hashTypedDataV4\s*\(|(?:\.|\b)(?:tryRecover|recover)\s*\(", re.I)
PERMIT_CONTEXT_RE = re.compile(r"\bDOMAIN_SEPARATOR\b|\bnonces\s*\[|\b_nonces\s*\[|\b_use(?:Checked)?Nonce\s*\(", re.I)
APPROVAL_TOKEN_RE = re.compile(r"\b(?:_approve|approve|allowance|allowances|_allowances|Approval)\b", re.I)
DEADLINE_RE = re.compile(
    r"(?:block\.timestamp\s*<=\s*(?:deadline|expiry|expires)|(?:deadline|expiry|expires)\s*>=\s*block\.timestamp|"
    r"block\.timestamp\s*>\s*(?:deadline|expiry|expires)|(?:deadline|expiry|expires)\s*<\s*block\.timestamp)",
    re.I,
)
NONCE_INC_RE = re.compile(
    r"(?:\+\+\s*_?nonces\s*\[[^\]]+\]|_?nonces\s*\[[^\]]+\]\s*\+\+|"
    r"_?nonces\s*\[[^\]]+\]\s*(?:\+=\s*1|=\s*[^;]+?\+\s*1)|"
    r"_use(?:Checked)?Nonce\s*\(|_consumeNonce\s*\(|_nonces\s*\.\s*(?:useNonce|consume)\s*\()",
    re.I | re.S,
)
LOW_S_RE = re.compile(
    r"(?:uint256\s*\(\s*s\s*\)|\bs\b)\s*(?:<=|<|>|>=)\s*(?:[A-Za-z_][A-Za-z0-9_]*HALF[A-Za-z0-9_]*|"
    r"[A-Za-z_][A-Za-z0-9_]*SECP[A-Za-z0-9_]*|0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0)",
    re.I,
)
V_GUARD_RE = re.compile(
    r"(?:v\s*==\s*27\s*\|\|\s*v\s*==\s*28|v\s*==\s*28\s*\|\|\s*v\s*==\s*27|"
    r"v\s*!=\s*27\s*&&\s*v\s*!=\s*28|v\s*!=\s*28\s*&&\s*v\s*!=\s*27|"
    r"27\s*<=\s*v\s*&&\s*v\s*<=\s*28|v\s*>=\s*27\s*&&\s*v\s*<=\s*28)",
    re.I,
)
COMPACT_SIG_RE = re.compile(
    r"(?:\b(?:vs|yParityAndS|rVs)\b[\s\S]{0,240}(?:0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff|>>\s*255|<<\s*255)|"
    r"(?:0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff|>>\s*255|<<\s*255)[\s\S]{0,240}\b(?:vs|yParityAndS|rVs)\b|EIP-?2098)",
    re.I,
)
OZ_RECOVER_RE = re.compile(r"(?:\bECDSA\s*\.\s*(?:tryRecover|recover)\s*\(|\.\s*(?:tryRecover|recover)\s*\()", re.I)
DOMAIN_VAR_RE = re.compile(
    r"\bbytes32\s+(?:public|private|internal|external|immutable|constant|override|\s)*\s*DOMAIN_SEPARATOR\s*(?:=|;)",
    re.I,
)
DOMAIN_ASSIGN_RE = re.compile(r"\bDOMAIN_SEPARATOR\s*=", re.I)
DOMAIN_REDERIVE_RE = re.compile(
    r"(?:function\s+DOMAIN_SEPARATOR\s*\([^)]*\)[^{]*\{[\s\S]*?block\.chainid[\s\S]*?\}|"
    r"function\s+_domainSeparatorV4\s*\([^)]*\)[^{]*\{[\s\S]*?block\.chainid[\s\S]*?\}|"
    r"\b_domainSeparatorV4\s*\(|\b_cachedChainId\b[\s\S]{0,220}\bblock\.chainid\b|"
    r"\bblock\.chainid\b[\s\S]{0,220}\b_cachedChainId\b)",
    re.I,
)


@dataclass(frozen=True)
class FunctionBlock:
    name: str
    start: int
    body_start: int
    end: int
    source: str
    body: str


@dataclass(frozen=True)
class Recovery:
    variable: str
    offset: int
    evidence: str


def blank_preserving_newlines(match: re.Match[str]) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def strip_comments_and_strings(text: str) -> str:
    return COMMENT_OR_STRING_RE.sub(blank_preserving_newlines, text)


def compact(text: str, limit: int = 520) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def find_matching_brace(text: str, open_index: int) -> int:
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    return len(text) - 1


def extract_functions(code: str) -> list[FunctionBlock]:
    functions: list[FunctionBlock] = []
    for match in FUNC_RE.finditer(code):
        brace = code.find("{", match.end())
        semicolon = code.find(";", match.end())
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue
        end = find_matching_brace(code, brace)
        functions.append(
            FunctionBlock(
                name=match.group("name"),
                start=match.start(),
                body_start=brace + 1,
                end=end,
                source=code[match.start() : end + 1],
                body=code[brace + 1 : end],
            )
        )
    return functions


def is_permit_shaped(function: FunctionBlock) -> bool:
    if "permit" in function.name.casefold():
        return True
    return bool(RECOVERY_SIGNAL_RE.search(function.body) and PERMIT_CONTEXT_RE.search(function.body))


def recoveries(function: FunctionBlock) -> list[Recovery]:
    items: list[Recovery] = []
    for match in RECOVER_ASSIGN_RE.finditer(function.body):
        variable = match.group("tuple_var") or match.group("var")
        if not variable:
            continue
        evidence = function.body[match.start() : min(len(function.body), match.end() + 180)]
        items.append(Recovery(variable=variable, offset=match.start(), evidence=compact(evidence)))
    return items


def approval_sink(function: FunctionBlock, variable: str) -> tuple[int, str] | None:
    escaped = re.escape(variable)
    patterns = [
        rf"\b_approve\s*\(\s*{escaped}\s*,",
        rf"\bapprove\s*\(\s*{escaped}\s*,",
        rf"\b_?allowances?\s*\[\s*{escaped}\s*\]\s*\[[^\]]+\]\s*=",
        rf"\b_?allowances?\s*\[[^\]]+\]\s*\[\s*{escaped}\s*\]\s*=",
        rf"\bemit\s+Approval\s*\(\s*{escaped}\s*,",
    ]
    for pattern in patterns:
        match = re.search(pattern, function.body, re.I | re.S)
        if match:
            return match.start(), compact(function.body[match.start() : min(len(function.body), match.end() + 180)])
    return None


def has_direct_zero_guard(body: str, variable: str) -> bool:
    escaped = re.escape(variable)
    patterns = [
        rf"\brequire\s*\([^;]*(?:{escaped}\s*!=\s*address\s*\(\s*0\s*\)|address\s*\(\s*0\s*\)\s*!=\s*{escaped})",
        rf"\bif\s*\([^)]*(?:{escaped}\s*==\s*address\s*\(\s*0\s*\)|address\s*\(\s*0\s*\)\s*==\s*{escaped})[^)]*\)\s*(?:revert|\{{[\s\S]{{0,160}}\brevert\b)",
    ]
    return any(re.search(pattern, body, re.I | re.S) for pattern in patterns)


def has_owner_binding_guard(body: str, variable: str) -> bool:
    escaped = re.escape(variable)
    equal_owner = any(
        re.search(pattern, body, re.I | re.S)
        for pattern in [
            rf"\brequire\s*\([^;]*(?:{escaped}\s*==\s*owner|owner\s*==\s*{escaped})",
            rf"\bif\s*\([^)]*(?:{escaped}\s*!=\s*owner|owner\s*!=\s*{escaped})[^)]*\)\s*(?:revert|\{{[\s\S]{{0,160}}\brevert\b)",
        ]
    )
    owner_nonzero = any(
        re.search(pattern, body, re.I | re.S)
        for pattern in [
            r"\brequire\s*\([^;]*(?:owner\s*!=\s*address\s*\(\s*0\s*\)|address\s*\(\s*0\s*\)\s*!=\s*owner)",
            r"\bif\s*\([^)]*(?:owner\s*==\s*address\s*\(\s*0\s*\)|address\s*\(\s*0\s*\)\s*==\s*owner)[^)]*\)\s*(?:revert|\{[\s\S]{0,160}\brevert\b)",
        ]
    )
    return bool(equal_owner and owner_nonzero)


def has_recovered_address_guard(body: str, variable: str) -> bool:
    return has_direct_zero_guard(body, variable) or has_owner_binding_guard(body, variable)


def has_malleability_guard(body: str) -> bool:
    if OZ_RECOVER_RE.search(body) and "ecrecover" not in body:
        return True
    return bool((LOW_S_RE.search(body) and V_GUARD_RE.search(body)) or COMPACT_SIG_RE.search(body))


def has_deadline_guard(body: str) -> bool:
    return bool(DEADLINE_RE.search(body))


def nonce_is_atomic(body: str, sink_offset: int) -> bool:
    for match in NONCE_INC_RE.finditer(body):
        if match.start() <= sink_offset:
            return True
    return False


def domain_separator_finding(path: Path, raw_text: str, code: str) -> dict[str, Any] | None:
    cached_var = DOMAIN_VAR_RE.search(code)
    if not cached_var:
        return None
    cached_assignment = DOMAIN_ASSIGN_RE.search(code)
    if not cached_assignment and "immutable" not in cached_var.group(0).casefold():
        return None
    if DOMAIN_REDERIVE_RE.search(code):
        return None
    return {
        "id": "PERMIT-SIG-VERIFY-DS-001",
        "severity": "MEDIUM",
        "vuln_class": VULN_CLASS,
        "class": VULN_CLASS,
        "detector": DETECTOR,
        "file": str(path),
        "line": line_for(raw_text, cached_var.start()),
        "title": "Cached DOMAIN_SEPARATOR lacks a chainId re-derive path",
        "evidence": compact(code[cached_var.start() : min(len(code), cached_var.end() + 360)]),
        "why": "A constructor/immutable DOMAIN_SEPARATOR without chainId-aware re-derivation can permit cross-fork replay if the chain id changes.",
    }


def permit_finding(path: Path, raw_text: str, function: FunctionBlock, recovery: Recovery, sink: tuple[int, str], index: int) -> dict[str, Any] | None:
    sink_offset, sink_evidence = sink
    missing: list[str] = []
    if not has_recovered_address_guard(function.body, recovery.variable):
        missing.append("missing recovered-signer zero-address/owner guard")
    if not has_malleability_guard(function.body):
        missing.append("missing low-s/v malleability guard or compact-signature normalization")
    if not nonce_is_atomic(function.body, sink_offset):
        missing.append("nonce is not consumed before/at the approval sink")
    if not missing:
        return None

    notes = list(missing)
    if not has_deadline_guard(function.body):
        notes.append("deadline is unchecked")
    return {
        "id": f"PERMIT-SIG-VERIFY-{index:03d}",
        "severity": "HIGH",
        "vuln_class": VULN_CLASS,
        "class": VULN_CLASS,
        "detector": DETECTOR,
        "file": str(path),
        "line": line_for(raw_text, function.start + recovery.offset),
        "function": function.name,
        "title": "Permit recovers a signer and grants approval without the full guard set",
        "evidence": compact(f"{recovery.evidence} ... {sink_evidence}"),
        "missing_guards": notes,
        "why": "Malformed or malleable signatures, zero-address recovery, or late nonce consumption can turn permit into replayable or zombie allowance authorization.",
    }


def scan_file(path: Path) -> list[dict[str, Any]]:
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    code = strip_comments_and_strings(raw_text)
    findings: list[dict[str, Any]] = []

    for function in extract_functions(code):
        if not is_permit_shaped(function):
            continue
        if not APPROVAL_TOKEN_RE.search(function.body):
            continue
        for recovery in recoveries(function):
            sink = approval_sink(function, recovery.variable)
            if sink is None:
                continue
            finding = permit_finding(path, raw_text, function, recovery, sink, len(findings) + 1)
            if finding is not None:
                findings.append(finding)
                break

    ds_finding = domain_separator_finding(path, raw_text, code)
    if ds_finding is not None:
        findings.append(ds_finding)
    return findings


def iter_solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    files: list[Path] = []
    for root, dirs, names in os.walk(target):
        dirs[:] = [name for name in dirs if name not in {".git", "node_modules", "out", "cache", "artifacts", "broadcast"}]
        for name in names:
            if name.endswith(".sol"):
                files.append(Path(root) / name)
    return sorted(files)


def summarize(findings: list[dict[str, Any]], files_scanned: int) -> dict[str, int]:
    summary = {"files_scanned": files_scanned, "findings": len(findings), "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
    for finding in findings:
        severity = str(finding.get("severity", ""))
        if severity in summary:
            summary[severity] += 1
    return summary


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity .sol file or directory to scan")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        print(
            json.dumps(
                display_paths({
                    "schema": "openwatch.findings.v1",
                    "detector": DETECTOR,
                    "target": str(target),
                    "status": "error",
                    "summary": {"files_scanned": 0, "findings": 0, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0},
                    "findings": [],
                    "errors": [f"target does not exist: {target}"],
                }, target, args.target),
                indent=2,
                sort_keys=True,
            )
        )
        return 2

    files = iter_solidity_files(target)
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    for file_path in files:
        try:
            findings.extend(scan_file(file_path))
        except OSError as exc:
            errors.append(f"{file_path}: {exc}")

    high_or_critical = sum(1 for item in findings if item.get("severity") in {"HIGH", "CRITICAL"})
    result: dict[str, Any] = {
        "schema": "openwatch.findings.v1",
        "detector": DETECTOR,
        "target": str(target),
        "status": "error" if errors or not files else ("review-needed" if findings else "pass"),
        "summary": summarize(findings, len(files)) | {"high_or_critical": high_or_critical},
        "findings": findings,
        "errors": errors or (["no Solidity files found"] if not files else []),
    }
    result = display_paths(result, target, args.target)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] != "error" else 2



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
