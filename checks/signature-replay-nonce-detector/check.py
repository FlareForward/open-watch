#!/usr/bin/env python3
"""Detect signature-authorized Solidity paths without a complete replay guard."""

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


SCHEMA = "openwatch.findings.v1"
DETECTOR_ID = "signature-replay-nonce-detector"
DIGEST_ASSIGN_RE = re.compile(
    r"\bbytes32\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
    r"keccak256\s*\(\s*abi\.encode(?:Packed)?\s*\((?P<inputs>.*?)\)\s*\)\s*;",
    re.DOTALL,
)
NONCE_NAME_RE = re.compile(r"nonce", re.IGNORECASE)
DEADLINE_NAME_RE = re.compile(r"deadline|expiry|expires|validUntil", re.IGNORECASE)
USED_ACCESS_RE = re.compile(
    r"(?P<map>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"\[\s*(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*\]",
    re.IGNORECASE,
)


@dataclass
class Function:
    file: str
    contract: str
    name: str
    header: str
    body: str
    line: int


@dataclass
class Recovery:
    digest: str
    evidence: str


def strip_comments_and_strings(source: str) -> str:
    chars = list(source)
    index = 0
    quote: str | None = None
    while index < len(chars):
        if quote:
            if chars[index] == "\\":
                chars[index] = " "
                if index + 1 < len(chars):
                    chars[index + 1] = " "
                index += 2
                continue
            if chars[index] == quote:
                quote = None
            if chars[index] != "\n":
                chars[index] = " "
            index += 1
            continue
        pair = "".join(chars[index : index + 2])
        if pair == "//":
            while index < len(chars) and chars[index] != "\n":
                chars[index] = " "
                index += 1
            continue
        if pair == "/*":
            chars[index] = chars[index + 1] = " "
            index += 2
            while index + 1 < len(chars) and "".join(chars[index : index + 2]) != "*/":
                if chars[index] != "\n":
                    chars[index] = " "
                index += 1
            if index + 1 < len(chars):
                chars[index] = chars[index + 1] = " "
                index += 2
            continue
        if chars[index] in {'"', "'"}:
            quote = chars[index]
            chars[index] = " "
        index += 1
    return "".join(chars)


def matching(source: str, start: int, opener: str, closer: str) -> int | None:
    depth = 0
    for index in range(start, len(source)):
        if source[index] == opener:
            depth += 1
        elif source[index] == closer:
            depth -= 1
            if depth == 0:
                return index
    return None


def contract_at(source: str, position: int) -> tuple[str, str]:
    declarations = list(
        re.finditer(r"\b(contract|library|interface)\s+([A-Za-z_][A-Za-z0-9_]*)", source[:position])
    )
    if not declarations:
        return "<unknown>", "contract"
    return declarations[-1].group(2), declarations[-1].group(1)


def functions(source: str, file: str) -> list[Function]:
    cleaned = strip_comments_and_strings(source)
    found: list[Function] = []
    pattern = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    for match in pattern.finditer(cleaned):
        params_end = matching(cleaned, match.end() - 1, "(", ")")
        if params_end is None:
            continue
        body_start = cleaned.find("{", params_end)
        semicolon = cleaned.find(";", params_end)
        if body_start < 0 or (semicolon >= 0 and semicolon < body_start):
            continue
        body_end = matching(cleaned, body_start, "{", "}")
        if body_end is None:
            continue
        contract, declaration_kind = contract_at(cleaned, match.start())
        header = cleaned[match.start() : body_start]
        if declaration_kind != "contract" or not re.search(r"\b(?:public|external)\b", header):
            continue
        found.append(
            Function(
                file=file,
                contract=contract,
                name=match.group(1),
                header=header,
                body=cleaned[body_start + 1 : body_end],
                line=cleaned.count("\n", 0, match.start()) + 1,
            )
        )
    return found


def digest_inputs(body: str) -> dict[str, set[str]]:
    return {
        match.group("name"): set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", match.group("inputs")))
        for match in DIGEST_ASSIGN_RE.finditer(body)
    }


def recoveries(body: str, digests: set[str]) -> list[Recovery]:
    found: list[Recovery] = []
    for digest in sorted(digests):
        patterns = (
            rf"\becrecover\s*\(\s*{re.escape(digest)}\b",
            rf"\b(?:recover|[A-Za-z_][A-Za-z0-9_]*recover[A-Za-z0-9_]*)\s*\(\s*{re.escape(digest)}\b",
            rf"\b(?:restore|[A-Za-z_][A-Za-z0-9_]*restore[A-Za-z0-9_]*)\s*\(\s*{re.escape(digest)}\b",
            rf"\b{re.escape(digest)}\s*\.\s*recover\s*\(",
        )
        for pattern in patterns:
            match = re.search(pattern, body, re.IGNORECASE)
            if match:
                found.append(Recovery(digest=digest, evidence=match.group(0).strip()))
                break
    return found


def nonce_guard(body: str, inputs: set[str]) -> tuple[bool, bool, list[str]]:
    nonce_inputs = sorted(name for name in inputs if NONCE_NAME_RE.search(name))
    if re.search(r"\b[A-Za-z_][A-Za-z0-9_]*\s*=\s*_useNonce\s*\(", body):
        return True, False, ["nonce consumed through _useNonce"]
    if not nonce_inputs:
        return False, False, []
    for nonce in nonce_inputs:
        checked = re.search(
            rf"require\s*\(\s*{re.escape(nonce)}\s*==\s*"
            rf"(?P<slot>[A-Za-z_][A-Za-z0-9_]*\s*\[[^\]]+\])(?P<increment>\+\+)?",
            body,
            re.DOTALL,
        )
        if not checked:
            continue
        slot = re.sub(r"\s+", "", checked.group("slot"))
        if checked.group("increment"):
            return True, False, [f"{nonce} is checked and consumed"]
        normalized = re.sub(r"\s+", "", body)
        real_write = (
            f"{slot}++" in normalized
            or f"++{slot}" in normalized
            or re.search(rf"{re.escape(slot)}(?:\+=1|={re.escape(slot)}\+1)", normalized) is not None
        )
        if real_write:
            return True, False, [f"{nonce} is checked and consumed"]
        return False, True, [f"{nonce} is present but its slot is not consumed"]
    return False, True, ["a nonce is signed but not consumed by the matching slot"]


def used_hash_guard(body: str, digest: str) -> tuple[bool, bool, list[str]]:
    accesses = [
        match
        for match in USED_ACCESS_RE.finditer(body)
        if re.search(r"used|spent|consumed", match.group("map"), re.IGNORECASE)
    ]
    digest_accesses = [match for match in accesses if match.group("key") == digest]
    if not digest_accesses:
        return False, False, []
    checked = any(
        re.search(
            rf"require\s*\(\s*!\s*{re.escape(match.group('map'))}\s*\[\s*{re.escape(digest)}\s*\]",
            body,
            re.IGNORECASE,
        )
        for match in digest_accesses
    )
    true_write = any(
        re.search(
            rf"{re.escape(match.group('map'))}\s*\[\s*{re.escape(digest)}\s*\]\s*=\s*true\s*;",
            body,
            re.IGNORECASE,
        )
        for match in digest_accesses
    )
    digest_reassigned = re.search(
        rf"\b{re.escape(digest)}\s*=\s*keccak256", body, re.IGNORECASE
    ) is not None
    if checked and true_write and not digest_reassigned:
        return True, False, ["the recovered digest is rejected and then consumed"]
    if checked or digest_accesses:
        return False, True, ["the recovered digest check is not paired with a matching consume"]
    return False, False, []


def deadline_guard(body: str, inputs: set[str]) -> tuple[bool, list[str]]:
    deadline_inputs = sorted(name for name in inputs if DEADLINE_NAME_RE.search(name))
    for deadline in deadline_inputs:
        guard = re.search(
            rf"require\s*\(\s*block\.timestamp\s*<=\s*{re.escape(deadline)}\s*(?P<tail>[^)]*)\)",
            body,
            re.DOTALL,
        )
        if guard and "||" not in guard.group("tail"):
            return True, [f"{deadline} is signed and enforced"]
    return False, []


def finding_for(function: Function, recovery: Recovery, inputs: set[str]) -> dict[str, Any] | None:
    nonce_full, nonce_partial, nonce_evidence = nonce_guard(function.body, inputs)
    used_full, used_partial, used_evidence = used_hash_guard(function.body, recovery.digest)
    deadline_full, deadline_evidence = deadline_guard(function.body, inputs)
    if nonce_full or used_full:
        return None
    partial = nonce_partial or used_partial
    severity = "MEDIUM" if partial else ("LOW" if deadline_full else "HIGH")
    missing: list[str] = []
    if not nonce_full:
        missing.append("nonce")
    if not used_full:
        missing.append("used_hash")
    if not deadline_full:
        missing.append("deadline")
    missing_text = ", ".join(missing)
    return {
        "file": function.file,
        "line": function.line,
        "contract": function.contract,
        "function": function.name,
        "severity": severity,
        "missing_guards": missing,
        "why": (
            f"Signature entry point `{function.name}` recovers a signed digest but lacks {missing_text}, "
            "so the same authorization can be accepted again without a matching one-time consume."
        ),
        "evidence": {
            "recovery": recovery.evidence,
            "digest": recovery.digest,
            "digest_inputs": sorted(inputs),
            "guards": nonce_evidence + used_evidence + deadline_evidence,
        },
    }


def analyze_file(path: Path) -> tuple[list[dict[str, Any]], int, int]:
    source = path.read_text(encoding="utf-8", errors="replace")
    findings: list[dict[str, Any]] = []
    candidate_count = 0
    verification_count = 0
    for function in functions(source, str(path)):
        digests = digest_inputs(function.body)
        edges = recoveries(function.body, set(digests))
        if not edges:
            continue
        candidate_count += 1
        verification_count += len(edges)
        edge_findings = [
            finding
            for edge in edges
            if (finding := finding_for(function, edge, digests[edge.digest])) is not None
        ]
        if edge_findings:
            rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
            findings.append(max(edge_findings, key=lambda item: rank[item["severity"]]))
    return findings, candidate_count, verification_count


def solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    if not target.is_dir():
        return []
    return sorted(path for path in target.rglob("*.sol") if path.is_file())


def analyze(target: Path) -> dict[str, Any]:
    files = solidity_files(target)
    findings: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    candidates = 0
    verification_functions = 0
    for path in files:
        try:
            file_findings, file_candidates, file_verifications = analyze_file(path)
        except OSError as exc:
            errors.append({"target": str(path), "message": str(exc)})
            continue
        findings.extend(file_findings)
        candidates += file_candidates
        verification_functions += file_verifications
    if not files:
        errors.append({"target": str(target), "message": "no Solidity files found"})
    status = "error" if errors else ("review-needed" if findings else "pass")
    return {
        "schema": SCHEMA,
        "detector": {"id": DETECTOR_ID, "substrate": "source-structure"},
        "status": status,
        "findings": findings,
        "summary": {
            "files_scanned": len(files),
            "candidate_functions": candidates,
            "verification_functions": verification_functions,
            "findings_reported": len(findings),
        },
        "errors": errors,
    }


def render_human(result: dict[str, Any]) -> str:
    lines = [
        f"{DETECTOR_ID}: {result['status']}",
        f"findings: {len(result['findings'])}",
        f"files_scanned: {result['summary']['files_scanned']}",
    ]
    for finding in result["findings"]:
        lines.append(
            f"- {finding['severity']} {finding['contract']}.{finding['function']} "
            f"({finding['file']}): missing={','.join(finding['missing_guards'])}"
        )
    for error in result["errors"]:
        lines.append(f"error: {error['target']}: {error['message']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity file or directory to scan")
    parser.add_argument("--solc-version", default="0.8.24", help="accepted for command compatibility")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", dest="format", action="store_const", const="json", default="json")
    output.add_argument("--human", dest="format", action="store_const", const="human")
    args = parser.parse_args(argv)

    target = Path(args.target).expanduser().resolve(strict=False)
    result = display_paths(analyze(target), target, args.target)
    print(render_human(result) if args.format == "human" else json.dumps(result, indent=2, sort_keys=True))
    return 2 if result["status"] == "error" else 0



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
