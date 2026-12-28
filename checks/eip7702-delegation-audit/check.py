#!/usr/bin/env python3
"""Heuristic defensive scanner for EIP-7702 delegated-EOA audit risks."""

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
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


SOLIDITY_SUFFIXES = {".sol"}
SKIP_DIRS = {
    ".git",
    "node_modules",
    "lib",
    "out",
    "dist",
    "build",
    "cache",
    "broadcast",
    "artifacts",
    "coverage",
    "test",
    "tests",
    "__tests__",
}


@dataclass(frozen=True)
class Finding:
    repo: str
    file: str
    line: int
    detector: str
    severity: str
    message: str
    evidence: str
    recommendation: str
    vuln_class: str = ""
    sites: tuple[dict[str, object], ...] = ()


DELEGATE_CUES = re.compile(
    r"\b(7702|delegat(?:e|ion)|account|wallet|executor|execute|batch|userop|entrypoint|paymaster|erc4337|erc7821)\b",
    re.IGNORECASE,
)
ERC7201_CUES = re.compile(r"erc7201|custom:storage-location|openzeppelin\.storage\.", re.IGNORECASE)
AUTH_GUARD_CUES = re.compile(
    r"\b(initializer|reinitializer|onlyOwner|onlyRole|onlyAdmin|onlySelf|onlyEntryPoint|onlyEntryPointOrSelf|"
    r"require\s*\(|revert\s+|_disableInitializers|constructor\s*\()",
    re.IGNORECASE,
)
CODE_LENGTH_PATTERN = re.compile(
    r"\b(extcodesize|\.code\.length|isContract\s*\(|Address\.isContract|codehash|extcodehash)\b",
    re.IGNORECASE,
)
VALUE_TRANSFER_PATTERN = re.compile(
    r"\.call\s*\{[^}]*\bvalue\s*:|\.transfer\s*\(|\.send\s*\(|safeTransfer(?:From)?\s*\(|\btransfer(?:From)?\s*\(",
    re.IGNORECASE | re.DOTALL,
)


LINE_PATTERNS: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "tx-origin-eoa-check",
        "medium",
        "tx.origin/msg.sender equality or tx.origin authorization can be unsafe after EIP-7702.",
        re.compile(
            r"(tx\.origin\s*={2,3}\s*msg\.sender|msg\.sender\s*={2,3}\s*tx\.origin|tx\.origin\s*[!=]=|tx\.origin\b)",
            re.IGNORECASE,
        ),
        "Replace EOA-origin heuristics with explicit authorization, signatures, roles, or standard reentrancy guards.",
    ),
    (
        "chain-id-zero-auth",
        "high",
        "Chain ID zero near authorization/delegation language can create cross-chain replay risk.",
        re.compile(
            r"((chain_?id|chainId|chainid)\s*[:=]\s*0\b|block\.chainid\s*={2,3}\s*0|\bchain\s*id\s*0\b)",
            re.IGNORECASE,
        ),
        "Use exact block.chainid unless a reviewed cross-chain authorization design requires chain ID zero.",
    ),
    (
        "erc4337-7702-composition",
        "high",
        "ERC-4337 callback/account code should be reviewed for EIP-7702 delegated-EOA composition.",
        re.compile(r"\b(handleOps|validateUserOp|validatePaymasterUserOp|postOp|PackedUserOperation|UserOperation|EntryPoint)\b"),
        "Bind validation to one exact operation and prevent callbacks from invoking delegated account code without fresh consent.",
    ),
]


INITIALIZE_PATTERN = re.compile(
    r"\bfunction\s+(initialize|init|setup|configure)\s*\([^)]*\)\s*(?:public|external)\b(?P<tail>[^{;]*)",
    re.IGNORECASE,
)
FUNCTION_PATTERN = re.compile(
    r"\bfunction\s+(?P<name>\w+)\s*\((?P<params>.*?)\)\s*(?P<tail>[^{;]*)\{",
    re.IGNORECASE | re.DOTALL,
)
CONTRACT_PATTERN = re.compile(
    r"^\s*(?:abstract\s+)?contract\s+([A-Za-z_][A-Za-z0-9_]*)\b(?P<header>[^{]*)\{",
    re.MULTILINE,
)
DELEGATECALL_PATTERN = re.compile(r"\b(?P<target>[A-Za-z_][A-Za-z0-9_]*)\s*\.\s*delegatecall\s*\(", re.IGNORECASE)
ADDRESS_PARAM_PATTERN = re.compile(
    r"\baddress(?:\s+payable)?(?:\s+(?:calldata|memory|storage))?\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b",
    re.IGNORECASE,
)


# The folder as the user typed it; findings never carry the machine path.
REPO_LABEL = "."


def iter_candidate_files(repo: Path) -> Iterable[Path]:
    for path in repo.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(repo).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if path.suffix in SOLIDITY_SUFFIXES:
            yield path


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def line_at(lines: list[str], index: int) -> str:
    if 0 <= index < len(lines):
        return lines[index].strip()
    return ""


def is_near_7702_context(lines: list[str], index: int) -> bool:
    start = max(0, index - 4)
    end = min(len(lines), index + 5)
    window = "\n".join(lines[start:end])
    return bool(re.search(r"\b(7702|authorization|authorize|delegate|delegation|setcode|set code)\b", window, re.IGNORECASE))


def scan_line_patterns(repo: Path, path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = str(path.relative_to(repo))
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        for detector, severity, message, pattern, recommendation in LINE_PATTERNS:
            if not pattern.search(line):
                continue
            if detector == "chain-id-zero-auth" and not is_near_7702_context(lines, idx):
                continue
            findings.append(
                Finding(
                    repo=REPO_LABEL,
                    file=rel,
                    line=idx + 1,
                    detector=detector,
                    severity=severity,
                    message=message,
                    evidence=stripped[:240],
                    recommendation=recommendation,
                )
            )
    return findings


def scan_unprotected_initializers(repo: Path, path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    rel = str(path.relative_to(repo))
    lines = text.splitlines()
    for match in INITIALIZE_PATTERN.finditer(text):
        tail = match.group("tail") or ""
        before_body = text[match.end() : match.end() + 120]
        if ";" in before_body.split("{", 1)[0]:
            continue
        start_line = line_number(text, match.start())
        line_idx = start_line - 1
        window = "\n".join(lines[line_idx : min(len(lines), line_idx + 8)])
        if AUTH_GUARD_CUES.search(tail) or AUTH_GUARD_CUES.search(window):
            continue
        findings.append(
            Finding(
                repo=REPO_LABEL,
                file=rel,
                line=start_line,
                detector="unprotected-initialize",
                severity="high",
                message="Initializer-like public/external function lacks an obvious initializer or authorization guard.",
                evidence=line_at(lines, line_idx)[:240],
                recommendation="Protect initialization with initializer/reinitializer plus owner/signature binding, or disable initializers in implementations.",
            )
        )
    return findings


def find_contract_body(text: str, open_brace: int) -> str:
    depth = 0
    for idx in range(open_brace, len(text)):
        char = text[idx]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace : idx + 1]
    return text[open_brace:]


def iter_functions(text: str):
    for match in FUNCTION_PATTERN.finditer(text):
        start = match.end() - 1
        depth = 0
        end = start
        for idx in range(start, len(text)):
            char = text[idx]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    end = idx + 1
                    break
        yield {
            "name": match.group("name"),
            "params": match.group("params") or "",
            "tail": match.group("tail") or "",
            "start": match.start(),
            "body_start": start,
            "end": end,
            "text": text[match.start() : end],
            "body": text[start:end],
        }


def address_param_names(params: str) -> set[str]:
    return {match.group("name") for match in ADDRESS_PARAM_PATTERN.finditer(params)}


def target_has_allowlist_gate(prefix: str, target_name: str) -> bool:
    target = re.escape(target_name)
    gate_patterns = [
        rf"\b(?:allowed|approved|trusted|permitted|whitelist|whitelisted|module|modules|capability)\w*\s*\[\s*{target}\s*\]",
        rf"\b(?:is)?(?:Allowed|Approved|Trusted|Permitted|Whitelisted|Module)\w*\s*\(\s*{target}\s*\)",
        rf"\b{target}\s*={2,3}\s*(?:trusted|approved|allowed|module|implementation)\w*\b",
        rf"\b(?:trusted|approved|allowed|module|implementation)\w*\s*={2,3}\s*{target}\b",
    ]
    return any(re.search(pattern, prefix, re.IGNORECASE) for pattern in gate_patterns)


def scan_unbounded_delegatecall_targets(repo: Path, path: Path, text: str) -> list[Finding]:
    if path.suffix not in SOLIDITY_SUFFIXES:
        return []
    findings: list[Finding] = []
    rel = str(path.relative_to(repo))
    lines = text.splitlines()
    for fn in iter_functions(text):
        if not re.search(r"\b(public|external)\b", fn["tail"], re.IGNORECASE):
            continue
        address_params = address_param_names(fn["params"])
        if not address_params:
            continue
        for match in DELEGATECALL_PATTERN.finditer(fn["body"]):
            target_name = match.group("target")
            if target_name not in address_params:
                continue
            prefix = fn["body"][: match.start()]
            if target_has_allowlist_gate(prefix, target_name):
                continue
            line = line_number(text, fn["body_start"] + match.start())
            findings.append(
                Finding(
                    repo=REPO_LABEL,
                    file=rel,
                    line=line,
                    detector="unbounded-delegatecall-target",
                    severity="high",
                    message="EIP-7702 delegated execution can delegatecall to a caller-selected target without an allowlist/module gate.",
                    evidence=line_at(lines, line - 1)[:240],
                    recommendation="Constrain delegated execution to reviewed modules or implementations before delegatecall; sponsor/owner authorization alone does not bound target behavior.",
                    vuln_class="eip7702-delegation-abuse",
                )
            )
            break
    return findings


def scan_code_length_gates(repo: Path, path: Path, text: str) -> list[Finding]:
    if path.suffix not in SOLIDITY_SUFFIXES:
        return []
    findings: list[Finding] = []
    rel = str(path.relative_to(repo))
    lines = text.splitlines()
    for contract_match in CONTRACT_PATTERN.finditer(text):
        contract_name = contract_match.group(1)
        contract_start = contract_match.end() - 1
        body = find_contract_body(text, contract_start)
        sites: list[dict[str, object]] = []
        for fn in iter_functions(body):
            protects_value = bool(VALUE_TRANSFER_PATTERN.search(fn["text"]))
            for match in CODE_LENGTH_PATTERN.finditer(fn["text"]):
                offset = contract_start + fn["start"] + match.start()
                line = line_number(text, offset)
                sites.append(
                    {
                        "line": line,
                        "function": fn["name"],
                        "evidence": line_at(lines, line - 1)[:240],
                        "protects_value_transfer": protects_value,
                    }
                )
        if not sites:
            continue
        has_value_transfer = any(bool(site["protects_value_transfer"]) for site in sites)
        findings.append(
            Finding(
                repo=REPO_LABEL,
                file=rel,
                line=int(sites[0]["line"]),
                detector="extcodesize-eoa-gate",
                severity="medium" if has_value_transfer else "low",
                message=(
                    "A code-size EOA gate appears in a function that also transfers value."
                    if has_value_transfer
                    else "Code-size EOA gates are unreliable for delegated EOAs."
                ),
                evidence=f"contract {contract_name} has {len(sites)} code-size gate site(s)",
                recommendation="Do not gate trust on EOA/code-size heuristics; use explicit capability or authorization checks.",
                sites=tuple(sites),
            )
        )
    return findings


def scan_missing_erc7201(repo: Path, path: Path, text: str) -> list[Finding]:
    if path.suffix not in SOLIDITY_SUFFIXES:
        return []
    findings: list[Finding] = []
    rel = str(path.relative_to(repo))
    for match in CONTRACT_PATTERN.finditer(text):
        name = match.group(1)
        header = match.group("header") or ""
        body = find_contract_body(text, match.end() - 1)
        contract_blob = f"{name}\n{header}\n{body[:6000]}"
        if not DELEGATE_CUES.search(contract_blob):
            continue
        if ERC7201_CUES.search(body):
            continue
        if re.search(r"\b(library|interface)\b", header, re.IGNORECASE):
            continue
        header_text = f" {header.strip()}" if header.strip() else ""
        findings.append(
            Finding(
                repo=REPO_LABEL,
                file=rel,
                line=line_number(text, match.start()),
                detector="delegate-missing-erc7201",
                severity="medium",
                message="Delegate/account/wallet/executor-intended contract has no visible ERC-7201 namespaced storage marker.",
                evidence=f"contract {name}{header_text}".strip()[:240],
                recommendation="If this can run as delegated EOA/account code, use ERC-7201 namespaced storage or document equivalent collision resistance.",
            )
        )
    return findings


def scan_repo(repo: Path) -> tuple[list[Finding], list[str], int]:
    warnings: list[str] = []
    findings: list[Finding] = []
    if not repo.exists() or not repo.is_dir():
        return findings, [f"folder unreadable or missing: {repo}"], 0
    files_scanned = 0
    for path in iter_candidate_files(repo):
        text = read_text(path)
        if text is None:
            warnings.append(f"could not read {path}")
            continue
        files_scanned += 1
        findings.extend(scan_line_patterns(repo, path, text))
        findings.extend(scan_code_length_gates(repo, path, text))
        findings.extend(scan_unprotected_initializers(repo, path, text))
        findings.extend(scan_unbounded_delegatecall_targets(repo, path, text))
        findings.extend(scan_missing_erc7201(repo, path, text))
    if not files_scanned:
        warnings.append("no Solidity files found")
    return findings, warnings, files_scanned


def summarize(findings: list[Finding]) -> dict[str, object]:
    by_detector: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_repo: dict[str, int] = {}
    for finding in findings:
        by_detector[finding.detector] = by_detector.get(finding.detector, 0) + 1
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_repo[finding.repo] = by_repo.get(finding.repo, 0) + 1
    return {
        "total_findings": len(findings),
        "by_severity": dict(sorted(by_severity.items())),
        "by_detector": dict(sorted(by_detector.items())),
        "by_repo": dict(sorted(by_repo.items())),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan Solidity repos for EIP-7702 delegated-EOA audit risk patterns.")
    parser.add_argument("target", help="Solidity folder to scan")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    args = parser.parse_args()

    target = Path(args.target).expanduser().resolve()
    global REPO_LABEL
    REPO_LABEL = args.target.rstrip("/") or "."
    findings, errors, files_scanned = scan_repo(target)
    status = "error" if errors else ("review" if findings else "pass")

    payload = {
        "schema": "openwatch.findings.v1",
        "detector": "eip7702-delegation-audit",
        "target": REPO_LABEL,
        "status": status,
        "notes": [
            "Heuristic defensive scan; findings are review prompts, not automatic exploit claims.",
            "Do not auto-fail solely on tx.origin findings; require explicit rationale for retained uses.",
        ],
        "summary": summarize(findings) | {"files_scanned": files_scanned},
        "errors": errors,
        "findings": [asdict(finding) for finding in findings],
    }

    payload = display_paths(payload, target, args.target)
    print(json.dumps(payload, indent=2 if args.pretty else None, sort_keys=True))
    return 2 if status == "error" else 0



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
    sys.exit(main())
