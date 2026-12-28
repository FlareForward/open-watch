#!/usr/bin/env python3
"""Read-only Solidity proof-completeness heuristic scanner."""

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

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CHECK_ROOT = Path(__file__).resolve().parent
PATTERN_PATH = CHECK_ROOT / "patterns" / "proof-completeness-antipatterns.json"

SINK_RE = re.compile(
    r"(\.call\s*\{|\.transfer\s*\(|\.send\s*\(|safeTransfer(?:From)?\s*\(|\btransfer(?:From)?\s*\(|\b_mint\s*\(|\bmint\s*\(|\bexecute\s*\(|\bclaim\s*\(|\bwithdraw\s*\(|\brelease\s*\(|\[[^\]]+\]\s*=|\.push\s*\()",
    re.I,
)
VERIFY_RE = re.compile(r"\b(?:MerkleProof\.)?(?:(?:verify|validate|check)[A-Za-z0-9_]*|verifyMerkleProof|verifyAttestation)\s*\(", re.I)
ROOT_BINDING_VERIFY_RE = re.compile(r"\b(?:MerkleProof\.)?(?:verify|verifyMerkleProof|verifyAttestation)\s*\(", re.I)
PROOF_PARAM_RE = re.compile(
    r"(?:bytes(?:32)?(?:\[\])?\s+(?:calldata|memory|storage)?\s*|bytes32\[\]\s+(?:calldata|memory|storage)?\s*|uint256\[\]\s+(?:calldata|memory|storage)?\s*)(\w*(?:proof|witness|merkle)\w*|attestationProof)",
    re.I,
)
ROOT_WORD_RE = re.compile(r"(trusted|accepted|stored|known|lightClient|relay|inbox|outbox|fdc|root|stateRoot|merkleRoot|attestationRoot|blockRoot)", re.I)
REPLAY_RE = re.compile(r"(consumed|processed|executed|used|spent|claimed|settled|seen|handled|redeemed)\s*(?:Messages|Message|Nonces|Nonce|Hashes|Hash|Claims|Claim)?\s*\[", re.I)
PREIMAGE_FIELDS = {
    "message-type": re.compile(r"(messageType|msgType|kind|action|selector)", re.I),
    "target": re.compile(r"(target|recipient|to|receiver|consumer)", re.I),
    "calldata": re.compile(r"(calldata|callData|dataHash|payload|payloadHash)", re.I),
    "source-chainid": re.compile(r"(sourceChainId|srcChainId|originChainId)", re.I),
    "dest-chainid": re.compile(r"(destChainId|destinationChainId|block\.chainid|chainid)", re.I),
    "nonce": re.compile(r"\b(nonce|messageId|requestId|roundId)\b", re.I),
}


def load_patterns() -> dict:
    return json.loads(PATTERN_PATH.read_text(encoding="utf-8"))


PATTERN_META = {p["id"]: p for p in load_patterns()["patterns"]}


def strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), src, flags=re.S)
    return re.sub(r"//.*", "", src)


def line_for_offset(src: str, offset: int) -> int:
    return src.count("\n", 0, offset) + 1


def snippet_at(src: str, offset: int) -> str:
    line = src.splitlines()[line_for_offset(src, offset) - 1] if src.splitlines() else ""
    return line.strip()[:220]


def add_finding(findings: list[dict], pid: str, file_path: Path, src: str, offset: int, snippet: str | None = None) -> None:
    meta = PATTERN_META[pid]
    findings.append(
        {
            "id": pid,
            "class": meta["class"],
            "vuln_class": "bridge-proof-absent-vs-valid" if pid == "proof_param_unverified" else meta["class"],
            "severity": meta["severity"],
            "file": str(file_path),
            "line": line_for_offset(src, max(offset, 0)),
            "snippet": (snippet if snippet is not None else snippet_at(src, max(offset, 0))),
            "why": meta["why"],
            "remediation": meta["remediation"],
        }
    )


def iter_functions(src: str):
    sig_re = re.compile(r"\bfunction\s+(\w+)\s*\((.*?)\)[^{;]*\{", re.S)
    for match in sig_re.finditer(src):
        start = match.end() - 1
        depth = 0
        end = start
        for i in range(start, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        yield {
            "name": match.group(1),
            "params": match.group(2),
            "start": match.start(),
            "body_start": start,
            "end": end,
            "text": src[match.start() : end],
            "body": src[start:end],
        }


def first_sink_offset(fn: dict) -> int | None:
    m = SINK_RE.search(fn["body"])
    return fn["body_start"] + m.start() if m else None


def verify_before_sink_references_proof(fn: dict, proof_name: str, sink_abs: int) -> bool:
    prefix = fn["text"][: max(0, sink_abs - fn["start"])]
    for m in VERIFY_RE.finditer(prefix):
        tail = prefix[m.start() : min(len(prefix), m.start() + 350)]
        if proof_name.lower() in tail.lower():
            gate_line_start = prefix.rfind("\n", 0, m.start()) + 1
            gate_line = prefix[gate_line_start : prefix.find("\n", m.start()) if "\n" in prefix[m.start() :] else len(prefix)]
            if re.search(r"\b(require|assert|if)\s*\(|=\s*.*verify|verify.*==\s*true", gate_line, re.I):
                return True
            if re.search(r"require\s*\([^;]{0,240}\b(ok|valid|verified|success)\b", prefix[m.end() : m.end() + 300], re.I):
                return True
    return False


def hash_preimage_text(fn_text: str) -> str:
    m = re.search(r"keccak256\s*\(\s*abi\.encode(?:Packed)?\s*\((.*?)\)\s*\)", fn_text, re.S)
    return m.group(1) if m else ""


def scan_source(file_path: Path, src: str) -> list[dict]:
    findings: list[dict] = []
    clean = strip_comments(src)

    for meta in PATTERN_META.values():
        regex = meta.get("regex")
        if not regex:
            continue
        try:
            for m in re.finditer(regex, clean, re.S | re.M):
                add_finding(findings, meta["id"], file_path, src, m.start())
        except re.error as exc:
            print(f"pattern {meta['id']} failed to compile: {exc}", file=sys.stderr)

    for fn in iter_functions(clean):
        sink = first_sink_offset(fn)
        has_sink = sink is not None
        proof_names = [m.group(1) for m in PROOF_PARAM_RE.finditer(fn["params"])]
        verify_calls = list(ROOT_BINDING_VERIFY_RE.finditer(fn["text"]))

        has_trusted_transport = bool(
            re.search(r"\b(?:trustedForwarder|relayer|keeper)\b", fn["text"], re.I)
        )
        has_transport_action = bool(
            re.search(r"\b(?:execute|claim|relay)\w*\b", fn["text"], re.I)
        )
        has_proof_context = bool(
            proof_names
            or verify_calls
            or re.search(r"\b[A-Za-z_]*root[A-Za-z_]*\b", fn["text"], re.I)
        )
        if has_trusted_transport and has_transport_action and has_proof_context:
            add_finding(
                findings,
                "trusted_forwarder_without_proof_domain",
                file_path,
                src,
                fn["start"],
                f"{fn['name']} combines a trusted transport path with proof or root handling",
            )

        if has_sink:
            for proof_name in proof_names:
                if not verify_before_sink_references_proof(fn, proof_name, sink):
                    add_finding(findings, "proof_param_unverified", file_path, src, sink, f"{fn['name']} proof parameter '{proof_name}' reaches sink without a verifier gate")
                    break

        if has_sink and proof_names:
            body_lower = fn["body"].lower()
            if re.search(r"if\s*\([^)]*(proof|attestation|merkle)\w*\.length\s*>\s*0[^)]*\)", fn["body"], re.I):
                add_finding(findings, "proof_optional_codepath", file_path, src, fn["body_start"], f"{fn['name']} branches on proof length before a sink")
            elif re.search(r"if\s*\([^)]*(skipProof|trusted|unchecked|fastPath)[^)]*\)", fn["body"], re.I):
                add_finding(findings, "proof_optional_codepath", file_path, src, fn["body_start"], f"{fn['name']} contains a proof bypass flag before a sink")

            if not REPLAY_RE.search(clean):
                add_finding(findings, "replay_nonce_absent", file_path, src, sink, f"{fn['name']} has a proof-shaped sink without an obvious consumed nonce/message hash mapping")
            else:
                external = re.search(r"(\.call\s*\{|safeTransfer|transfer\s*\(|send\s*\()", fn["body"], re.I)
                mark = re.search(r"(consumed|processed|executed|used|claimed)\w*\s*\[[^\]]+\]\s*=\s*true", fn["body"], re.I)
                if external and mark and external.start() < mark.start():
                    add_finding(findings, "external_call_before_nonce_mark", file_path, src, fn["body_start"] + external.start())

        if verify_calls:
            for vc in verify_calls:
                call_tail = fn["text"][vc.start() : min(len(fn["text"]), vc.start() + 400)]
                if not ROOT_WORD_RE.search(call_tail):
                    add_finding(findings, "missing_source_root_binding", file_path, src, fn["start"] + vc.start())

            merkle_verify = re.search(r"(MerkleProof\.verify|verifyMerkleProof)", fn["text"], re.I)
            if has_sink and merkle_verify:
                preimage = hash_preimage_text(fn["text"])
                if preimage:
                    missing = [name for name, rx in PREIMAGE_FIELDS.items() if not rx.search(preimage)]
                    if missing:
                        add_finding(findings, "incomplete_preimage", file_path, src, fn["text"].find(preimage) + fn["start"], f"{fn['name']} leaf preimage missing: {', '.join(missing)}")

                if re.search(r"(target|callData|payload|recipient|to)", fn["params"], re.I) and preimage and not re.search(r"(target|callData|payload|recipient|to|dataHash|payloadHash)", preimage, re.I):
                    add_finding(findings, "calldata_message_not_bound_to_leaf", file_path, src, sink or fn["start"])

        if re.search(r"abi\.decode\s*\([^;]*(attestation|Attestation)", fn["text"], re.I) and has_sink:
            prefix = fn["text"][: max(0, sink - fn["start"])]
            if not re.search(r"require\s*\([^;]*verifyAttestation|verifyAttestation[^;]*\)\s*;", prefix, re.I | re.S):
                add_finding(findings, "attestation_struct_trusted_without_verify", file_path, src, sink, f"{fn['name']} uses decoded attestation data before a verifyAttestation gate")

        if re.search(r"verifyAttestation", fn["text"]) and has_sink:
            after_verify = fn["text"][fn["text"].find("verifyAttestation") :]
            if not re.search(r"(attestationType|requestType|round|votingRound|sourceId|source)", after_verify, re.I):
                add_finding(findings, "fdc_round_or_type_unchecked", file_path, src, fn["start"] + fn["text"].find("verifyAttestation"))

    return dedupe(findings)


def dedupe(findings: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for f in findings:
        key = (f["id"], f["file"], f["line"], f["snippet"])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def solidity_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path] if path.suffix == ".sol" else []
    return sorted(p for p in path.rglob("*.sol") if p.is_file())


def severity_allows(finding: dict, min_severity: str) -> bool:
    return SEVERITY_ORDER[finding["severity"]] >= SEVERITY_ORDER[min_severity]


def render_text(result: dict) -> str:
    lines = [
        f"VERDICT: {result['verdict']}",
        f"FILES_SCANNED: {result['files_scanned']}",
        f"FINDINGS: {len(result['findings'])}",
        "CLASS_COUNTS: " + json.dumps(result["class_counts"], sort_keys=True),
    ]
    for f in result["findings"]:
        lines.append(f"{f['severity'].upper()} {f['id']} {f['file']}:{f['line']} :: {f['snippet']}")
        lines.append(f"  why: {f['why']}")
        lines.append(f"  fix: {f['remediation']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit Solidity for proof-absent != proof-valid anti-patterns.")
    parser.add_argument("path", nargs="?", help="A .sol file or directory of .sol files.")
    parser.add_argument("--sol-dir", dest="sol_dir", help="Directory of .sol files; alternative to positional path.")
    parser.add_argument("--json", action="store_true", help="Retained as a no-op; JSON is the default.")
    parser.add_argument("--human", action="store_true", help="Emit the legacy text report.")
    parser.add_argument("--min-severity", choices=sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get), default="low")
    args = parser.parse_args(argv)

    target = Path(args.sol_dir or args.path or ".").resolve()
    files = solidity_files(target)
    findings = []
    errors: list[str] = [] if files else ["no Solidity files found"]
    for file_path in files:
        try:
            src = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"could not read {file_path}: {exc}")
            continue
        findings.extend(scan_source(file_path, src))

    findings = [f for f in findings if severity_allows(f, args.min_severity)]
    findings.sort(key=lambda f: (f["file"], f["line"], -SEVERITY_ORDER[f["severity"]], f["id"]))
    class_counts: dict[str, int] = {}
    for f in findings:
        class_counts[f["class"]] = class_counts.get(f["class"], 0) + 1

    status = "ERROR" if errors else ("FINDINGS" if findings else "CLEAN")
    result = {
        "schema": "openwatch.findings.v1",
        "status": status,
        "verdict": status,
        "files_scanned": len(files),
        "class_counts": class_counts,
        "findings": findings,
        "errors": errors,
    }
    typed_target = args.sol_dir or args.path or "."
    result = display_paths(result, target, typed_target)
    print(render_text(result) if args.human else json.dumps(result, indent=2, sort_keys=True))
    if errors:
        return 2
    return 1 if findings else 0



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
