#!/usr/bin/env python3
"""Read-only prefilter for zero activation-delay privileged registration bugs."""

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
from typing import Any


VULN_CLASS = "zero-activation-delay-registration"
SCANNER_ID = "zero-activation-delay-registration-audit"

ZERO_DELAY_RE = re.compile(
    r"\b(?P<name>[A-Za-z_][A-Za-z0-9_]*(?:DELAY|Delay|delay|VALIDITY|Validity|validity|WINDOW|Window|window)|activationDelay|challengePeriod|timelock)\b"
    r"(?P<middle>[^;\n=]{0,120})=\s*0\b"
)
NONZERO_DELAY_RE = re.compile(
    r"\b(?P<name>[A-Za-z_][A-Za-z0-9_]*(?:DELAY|Delay|delay|VALIDITY|Validity|validity|WINDOW|Window|window)|activationDelay|challengePeriod|timelock)\b"
    r"(?P<middle>[^;\n=]{0,120})=\s*(?!0\b)(?:[1-9][0-9_]*|[A-Za-z_][A-Za-z0-9_]*\s*(?:minutes|hours|days|weeks)|[1-9][0-9_]*\s*(?:minutes|hours|days|weeks))\b"
)
PRIVILEGED_RE = re.compile(
    r"\b(prover|attestor|validator|oracle|guardian|signer|relayer|keeper|committee|verifier|registry|instance|enclave|sgx|trusted)\b",
    re.I,
)
REGISTER_RE = re.compile(r"\b(register|add|attest|enroll|authorize|whitelist|setTrusted|trust|activate)\w*\b", re.I)
CONSUME_RE = re.compile(r"\b(checkpoint|process|verify|release|execute|consume|relay|saveCheckpoint|prove|validate)\w*\b", re.I)
GATE_RE = re.compile(
    r"block\.(?:timestamp|number)\s*(?:>=|>|==|<=|<).{0,120}(?:registered|activation|valid|delay|challenge|timelock|window)"
    r"|(?:registered|activation|valid|delay|challenge|timelock|window).{0,120}block\.(?:timestamp|number)"
    r"|sameBlock|sameTx|alreadyActive|notActiveYet",
    re.I | re.S,
)


def strip_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", lambda match: "\n" * match.group(0).count("\n"), source, flags=re.S)
    source = re.sub(r"//.*", "", source)
    return source


def line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    return sorted(path for path in target.rglob("*.sol") if path.is_file())


def extract_functions(source: str) -> list[dict[str, Any]]:
    functions: list[dict[str, Any]] = []
    for match in re.finditer(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)[^{;]*\{", source):
        depth = 1
        index = match.end()
        while index < len(source) and depth:
            if source[index] == "{":
                depth += 1
            elif source[index] == "}":
                depth -= 1
            index += 1
        if depth == 0:
            functions.append(
                {
                    "name": match.group("name"),
                    "start": match.start(),
                    "end": index,
                    "body": source[match.start() : index],
                }
            )
    return functions


def has_register_then_consume(functions: list[dict[str, Any]]) -> tuple[bool, str | None]:
    for fn in functions:
        body = fn["body"]
        register = REGISTER_RE.search(body)
        consume = CONSUME_RE.search(body)
        if register and consume and register.start() < consume.start() and not GATE_RE.search(body):
            return True, str(fn["name"])
    return False, None


def delay_enforced_near_use(functions: list[dict[str, Any]]) -> bool:
    for fn in functions:
        if CONSUME_RE.search(fn["body"]) and GATE_RE.search(fn["body"]):
            return True
    return False


def scan_file(path: Path, root: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    source = strip_comments(raw)
    functions = extract_functions(source)
    privileged = bool(PRIVILEGED_RE.search(source))
    zero_matches = list(ZERO_DELAY_RE.finditer(source))
    nonzero_matches = list(NONZERO_DELAY_RE.finditer(source))
    register_consume, flow_function = has_register_then_consume(functions)
    enforced_gate = delay_enforced_near_use(functions)
    findings: list[dict[str, Any]] = []
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)

    for match in zero_matches:
        name = match.group("name")
        line = line_number(source, match.start())
        if privileged:
            severity = "high"
            title = "Privileged-role registration uses a zero activation delay"
        else:
            severity = "medium"
            title = "Zero activation-like delay needs context review"
        evidence_bits = [f"{name} = 0 at line {line}"]
        if privileged:
            evidence_bits.append("privileged registry terminology co-occurs")
        if register_consume:
            evidence_bits.append(f"register-then-consume flow in {flow_function}() lacks a timing gate")
        elif not enforced_gate:
            evidence_bits.append("no timestamp/block activation gate found near privileged use")

        findings.append(
            {
                "id": f"ZAD-{len(findings) + 1:03d}",
                "source": SCANNER_ID,
                "vuln_class": VULN_CLASS,
                "category": "activation-timing-review-needed",
                "severity": severity,
                "file": rel,
                "line": line,
                "title": title,
                "evidence": "; ".join(evidence_bits),
                "confidence": "high" if severity == "high" and (register_consume or not enforced_gate) else "review",
            }
        )

    if privileged and nonzero_matches and not zero_matches and not enforced_gate:
        first = nonzero_matches[0]
        findings.append(
            {
                "id": "ZAD-INFO-001",
                "source": SCANNER_ID,
                "vuln_class": VULN_CLASS,
                "category": "activation-timing-review-needed",
                "severity": "info",
                "file": rel,
                "line": line_number(source, first.start()),
                "title": "Non-zero activation delay declared; verify enforcement",
                "evidence": f"{first.group('name')} appears non-zero, but no use-site gate was recognized",
                "confidence": "review",
            }
        )

    return findings


def summarize(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0, "total": len(findings)}
    for finding in findings:
        sev = str(finding.get("severity", "unknown")).lower()
        counts[sev if sev in counts else "unknown"] += 1
    return counts


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Detect zero activation-delay privileged registration patterns in Solidity.")
    parser.add_argument("target", help="Solidity file or directory to scan")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON")
    args = parser.parse_args(argv)

    target = Path(args.target).resolve()
    if not target.exists():
        print(
            json.dumps(
                display_paths({
                    "schema": "openwatch.findings.v1",
                    "status": "error",
                    "scanner": SCANNER_ID,
                    "target": str(target),
                    "findings": [],
                    "errors": [f"target does not exist: {target}"],
                }, target, args.target),
                sort_keys=True,
            )
        )
        return 2

    root = target if target.is_dir() else target.parent
    files = solidity_files(target)
    findings: list[dict[str, Any]] = []
    for path in files:
        findings.extend(scan_file(path.resolve(), root.resolve()))

    output = {
        "schema": "openwatch.findings.v1",
        "status": "error" if not files else ("review" if findings else "pass"),
        "scanner": SCANNER_ID,
        "mode": "read-only-prefilter",
        "label": "activation-timing-review-needed",
        "vuln_class": VULN_CLASS,
        "target": str(target),
        "summary": summarize(findings),
        "findings": findings,
        "errors": [] if files else ["no Solidity files found"],
    }
    output = display_paths(output, target, args.target)
    print(json.dumps(output, indent=2 if args.pretty else None, sort_keys=True))
    return 2 if not files else 0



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
