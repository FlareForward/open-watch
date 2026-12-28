#!/usr/bin/env python3
"""Read-only heuristic detector for solc via-IR TSTORE/SSTORE collision risk."""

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
from typing import Any, Iterable


SCHEMA = "openwatch.findings.v1"
DETECTOR = "solc-tstore-sstore-collision-audit"
AFFECTED_PATCHES = set(range(28, 34))
VERSION_RE = re.compile(r"\b(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d{1,3})\b")
PRAGMA_RE = re.compile(r"\bpragma\s+solidity\s+(?P<expr>[^;]+);", re.I)
CONFIG_VERSION_RE = re.compile(
    r"\b(?:solc_version|solidity_version|compiler_version|version)\b\s*[:=]\s*[\"'](?P<expr>[^\"']+)[\"']",
    re.I,
)
ZERO_VALUES = (
    "0",
    "false",
    "address(0)",
    "bytes32(0)",
    "uint256(0)",
    "uint128(0)",
    "uint64(0)",
    "uint32(0)",
    "uint16(0)",
    "uint8(0)",
    "int256(0)",
)


@dataclass(frozen=True)
class Variable:
    name: str
    typ: str
    transient: bool
    file: str
    line: int


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//.*", "", text)


def line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def normalize_type(raw: str) -> str:
    raw = " ".join(raw.split())
    raw = re.sub(r"\b(public|private|internal|external|constant|immutable|override|virtual|transient)\b", "", raw)
    raw = re.sub(r"\s+", " ", raw).strip()
    return raw


def solidity_files(target: Path) -> list[Path]:
    if target.is_file() and target.suffix == ".sol":
        return [target]
    if target.is_dir():
        return sorted(p for p in target.rglob("*.sol") if p.is_file())
    return []


def config_files(target: Path) -> list[Path]:
    if target.is_file():
        return []
    base = target
    names = {
        "foundry.toml",
        "hardhat.config.js",
        "hardhat.config.ts",
        "hardhat.config.cjs",
        "hardhat.config.mjs",
        "truffle-config.js",
        "remappings.txt",
    }
    return sorted(p for p in base.rglob("*") if p.is_file() and p.name in names)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def source_line_text(path: str, line: int) -> str:
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if line <= 0 or line > len(lines):
        return ""
    return lines[line - 1].strip()


def version_tuple(raw: str) -> tuple[int, int, int]:
    major, minor, patch = raw.split(".")
    return int(major), int(minor), int(patch)


def version_text(version: tuple[int, int, int]) -> str:
    return f"{version[0]}.{version[1]}.{version[2]}"


def sort_versions(versions: Iterable[str]) -> list[str]:
    return sorted(set(versions), key=version_tuple)


def compare_versions(left: tuple[int, int, int], right: tuple[int, int, int]) -> int:
    return (left > right) - (left < right)


def caret_upper_bound(version: tuple[int, int, int]) -> tuple[int, int, int]:
    major, minor, patch = version
    if major > 0:
        return major + 1, 0, 0
    if minor > 0:
        return major, minor + 1, 0
    return major, minor, patch + 1


def tilde_upper_bound(version: tuple[int, int, int]) -> tuple[int, int, int]:
    major, minor, _patch = version
    return major, minor + 1, 0


def exact_version_expression(expr: str) -> tuple[int, int, int] | None:
    match = re.fullmatch(r"\s*=?\s*(\d+\.\d+\.\d{1,3})\s*", expr)
    if not match:
        return None
    return version_tuple(match.group(1))


def version_satisfies(candidate: tuple[int, int, int], op: str, raw_version: str) -> bool:
    version = version_tuple(raw_version)
    if op == "^":
        return compare_versions(candidate, version) >= 0 and compare_versions(candidate, caret_upper_bound(version)) < 0
    if op == "~":
        return compare_versions(candidate, version) >= 0 and compare_versions(candidate, tilde_upper_bound(version)) < 0
    if op == ">=":
        return compare_versions(candidate, version) >= 0
    if op == ">":
        return compare_versions(candidate, version) > 0
    if op == "<=":
        return compare_versions(candidate, version) <= 0
    if op == "<":
        return compare_versions(candidate, version) < 0
    return compare_versions(candidate, version) == 0


def expression_allows_version(expr: str, candidate: tuple[int, int, int]) -> bool:
    clauses = [clause.strip() for clause in re.split(r"\s*\|\|\s*", expr) if clause.strip()]
    for clause in clauses:
        terms = re.findall(r"(\^|~|>=|<=|>|<|=)?\s*(\d+\.\d+\.\d{1,3})", clause)
        if terms and all(version_satisfies(candidate, op or "=", raw_version) for op, raw_version in terms):
            return True
    return False


def version_expressions_in_text(text: str) -> list[dict[str, str]]:
    expressions: list[dict[str, str]] = []
    for match in PRAGMA_RE.finditer(text):
        expressions.append({"source": "pragma", "expression": " ".join(match.group("expr").split())})
    for match in CONFIG_VERSION_RE.finditer(text):
        expressions.append({"source": "config", "expression": " ".join(match.group("expr").split())})
    return expressions


def compiler_version_evidence(text: str) -> dict[str, Any]:
    confirmed_affected: set[str] = set()
    floating_affected: set[str] = set()
    safe_versions: set[str] = set()
    pinned_safe_versions: set[str] = set()
    pinned_unaffected_versions: set[str] = set()
    exact_safe_config_versions: set[str] = set()
    expressions: list[dict[str, Any]] = []
    affected_candidates = [(0, 8, patch) for patch in sorted(AFFECTED_PATCHES)]

    for entry in version_expressions_in_text(text):
        expr = entry["expression"]
        source = entry["source"]
        exact = exact_version_expression(expr)
        record: dict[str, Any] = {"source": source, "expression": expr}

        if exact is not None:
            label = version_text(exact)
            record["kind"] = "pinned"
            record["version"] = label
            if exact[0] == 0 and exact[1] == 8 and exact[2] in AFFECTED_PATCHES:
                confirmed_affected.add(label)
                record["affected"] = True
            else:
                pinned_unaffected_versions.add(label)
                record["affected"] = False
                if exact[0] == 0 and exact[1] == 8 and exact[2] >= 34:
                    safe_versions.add(label)
                    pinned_safe_versions.add(label)
                    if source == "config":
                        exact_safe_config_versions.add(label)
            expressions.append(record)
            continue

        allowed = [version_text(candidate) for candidate in affected_candidates if expression_allows_version(expr, candidate)]
        record["kind"] = "range"
        record["affected_versions_allowed"] = allowed
        if allowed:
            floating_affected.update(allowed)
        for match in VERSION_RE.finditer(expr):
            version = version_tuple(match.group(0))
            if version[0] == 0 and version[1] == 8 and version[2] >= 34:
                safe_versions.add(version_text(version))
        expressions.append(record)

    possible_by_range = bool(floating_affected) and not exact_safe_config_versions
    possible_affected = set(confirmed_affected)
    if possible_by_range:
        possible_affected.update(floating_affected)

    return {
        "affected_versions": sort_versions(possible_affected),
        "safe_versions": sort_versions(safe_versions),
        "confirmed_affected_versions": sort_versions(confirmed_affected),
        "floating_affected_versions": sort_versions(floating_affected if possible_by_range else []),
        "pinned_safe_versions": sort_versions(pinned_safe_versions),
        "pinned_unaffected_versions": sort_versions(pinned_unaffected_versions),
        "exact_safe_config_versions": sort_versions(exact_safe_config_versions),
        "expressions": expressions,
        "version_gate": "confirmed-affected"
        if confirmed_affected
        else "floating-range-overlaps-affected"
        if possible_by_range
        else "not-affected-or-unknown",
    }


def affected_versions_in_text(text: str) -> list[str]:
    return compiler_version_evidence(text)["affected_versions"]


def safe_versions_in_text(text: str) -> list[str]:
    return compiler_version_evidence(text)["safe_versions"]


def has_via_ir(text: str) -> bool:
    patterns = [
        r"\bviaIR\s*[:=]\s*true\b",
        r"\bvia_ir\s*=\s*true\b",
        r"--via-ir\b",
    ]
    return any(re.search(pattern, text, flags=re.I) for pattern in patterns)


def has_transient_ops(text: str) -> bool:
    return bool(re.search(r"\btransient\b|\b(?:tstore|tload)\s*\(", text, flags=re.I))


def discover_variables(clean: str, path: Path) -> list[Variable]:
    variables: list[Variable] = []
    decl_line = re.compile(r"(?m)^\s*(?P<body>[^;\n()]+?)\s*(?:=[^;\n]*)?;")
    skipped_heads = {
        "delete",
        "emit",
        "for",
        "if",
        "import",
        "pragma",
        "return",
        "revert",
        "using",
        "while",
    }
    for match in decl_line.finditer(clean):
        raw_line = match.group("body").strip()
        if not raw_line:
            continue
        head = raw_line.split(None, 1)[0]
        if head in skipped_heads:
            continue
        if any(token in raw_line for token in ("function ", "event ", "error ", "struct ", "enum ", "modifier ")):
            continue
        name_match = re.search(r"\b([A-Za-z_][\w]*)\s*$", raw_line)
        if not name_match:
            continue
        name = name_match.group(1)
        typ = normalize_type(raw_line[: name_match.start()])
        transient = bool(re.search(r"\btransient\b", raw_line))
        if not typ or typ in {"return", "returns", "if", "for", "while"}:
            continue
        variables.append(
            Variable(
                name=name,
                typ=typ,
                transient=transient,
                file=str(path),
                line=line_number(clean, match.start()),
            )
        )
    return variables


def cleared_names(clean: str, names: Iterable[str]) -> set[str]:
    cleared: set[str] = set()
    for name in names:
        escaped = re.escape(name)
        if re.search(rf"\bdelete\s+{escaped}\b", clean):
            cleared.add(name)
            continue
        zero_alt = "|".join(re.escape(v) for v in ZERO_VALUES)
        if re.search(rf"\b{escaped}\s*=\s*(?:{zero_alt})\s*;", clean):
            cleared.add(name)
    return cleared


def analyze(target: Path) -> dict:
    sol_files = solidity_files(target)
    cfg_files = config_files(target)
    file_records = []
    all_source = ""
    all_config = ""
    all_vars: list[Variable] = []
    all_cleared: set[str] = set()

    for path in sol_files:
        raw = read_text(path)
        clean = strip_comments(raw)
        file_version_evidence = compiler_version_evidence(clean)
        vars_for_file = discover_variables(clean, path)
        cleared = cleared_names(clean, [v.name for v in vars_for_file])
        all_source += "\n" + clean
        all_vars.extend(vars_for_file)
        all_cleared.update(cleared)
        file_records.append(
            {
                "path": str(path),
                "affected_versions": file_version_evidence["affected_versions"],
                "safe_versions": file_version_evidence["safe_versions"],
                "compiler_version": file_version_evidence,
                "transient_usage": has_transient_ops(clean),
                "variables": [v.__dict__ for v in vars_for_file],
                "cleared_variables": sorted(cleared),
            }
        )

    for path in cfg_files:
        all_config += "\n" + read_text(path)

    version_evidence = compiler_version_evidence(all_source + "\n" + all_config)
    affected_versions = version_evidence["affected_versions"]
    safe_versions = version_evidence["safe_versions"]
    via_ir = has_via_ir(all_source + "\n" + all_config)
    transient_usage = has_transient_ops(all_source)

    transient_vars = [v for v in all_vars if v.transient]
    persistent_vars = [v for v in all_vars if not v.transient]
    same_type_pairs = [
        {
            "type": t.typ,
            "transient": t.name,
            "persistent": p.name,
            "file": t.file,
            "line": t.line,
            "transient_line": t.line,
            "persistent_line": p.line,
        }
        for t in transient_vars
        for p in persistent_vars
        if t.typ == p.typ
    ]
    cleared_same_type_pairs = [
        pair
        for pair in same_type_pairs
        if pair["transient"] in all_cleared and pair["persistent"] in all_cleared
    ]

    compiler_confirmed_affected = bool(version_evidence["confirmed_affected_versions"])
    compiler_range_can_resolve_affected = bool(version_evidence["floating_affected_versions"])
    compiler_version_gate = compiler_confirmed_affected or compiler_range_can_resolve_affected
    supporting_condition_count = sum(
        1 for value in (via_ir, transient_usage, bool(cleared_same_type_pairs)) if value
    )
    conditions = {
        "affected_solc_0_8_28_to_0_8_33": compiler_confirmed_affected,
        "compiler_range_can_resolve_to_affected_solc_0_8_28_to_0_8_33": compiler_range_can_resolve_affected,
        "via_ir_enabled": via_ir,
        "transient_storage_used": transient_usage,
        "same_type_transient_and_persistent_cleared": bool(cleared_same_type_pairs),
    }

    findings = []
    if compiler_confirmed_affected and via_ir and transient_usage and cleared_same_type_pairs:
        site_file, site_line = finding_site(cleared_same_type_pairs, transient_vars, persistent_vars, sol_files, target)
        reason = "solc 0.8.28-0.8.33, via-IR, transient storage, and same-typed transient/persistent clears co-occur."
        findings.append(
            {
                "id": "solc-tstore-sstore-cache-key-collision",
                "rule": "solc-tstore-sstore-cache-key-collision",
                "file": site_file,
                "line": site_line,
                "site": f"{site_file}:{site_line}",
                "severity": "HIGH",
                "title": "Potential solc via-IR TSTORE/SSTORE cache-key collision exposure",
                "why": reason,
                "reason": reason,
                "code": source_line_text(site_file, site_line),
                "evidence": {
                    "affected_versions": affected_versions,
                    "compiler_version": version_evidence,
                    "via_ir": via_ir,
                    "cleared_same_type_pairs": cleared_same_type_pairs,
                },
                "required_verification": "Compile with the exact affected solc and via-IR settings, then inspect IR/bytecode for tstore vs sstore at clearing sites, or upgrade to solc >=0.8.34.",
            }
        )
    elif compiler_version_gate and supporting_condition_count >= 1:
        site_file, site_line = finding_site(cleared_same_type_pairs, transient_vars, persistent_vars, sol_files, target)
        if compiler_range_can_resolve_affected and supporting_condition_count == 3:
            reason = "A floating compiler range can resolve into solc 0.8.28-0.8.33; verify the exact deployment compiler and build settings."
        else:
            reason = "Some but not all exposure conditions were observed; verify deployment compiler and build settings."
        findings.append(
            {
                "id": "partial-tstore-sstore-collision-risk",
                "rule": "partial-tstore-sstore-collision-risk",
                "file": site_file,
                "line": site_line,
                "site": f"{site_file}:{site_line}",
                "severity": "MEDIUM",
                "title": "Partial indicators for TSTORE/SSTORE collision risk",
                "why": reason,
                "reason": reason,
                "code": source_line_text(site_file, site_line),
                "conditions": conditions,
                "evidence": {
                    "affected_versions": affected_versions,
                    "compiler_version": version_evidence,
                    "supporting_conditions_observed": supporting_condition_count,
                },
            }
        )
    elif compiler_version_gate:
        site_file, site_line = finding_site(cleared_same_type_pairs, transient_vars, persistent_vars, sol_files, target)
        reason = "Compiler-version exposure was observed, but no source or build indicators were present."
        findings.append(
            {
                "id": "single-tstore-sstore-collision-indicator",
                "rule": "single-tstore-sstore-collision-indicator",
                "file": site_file,
                "line": site_line,
                "site": f"{site_file}:{site_line}",
                "severity": "INFO",
                "title": "Single indicator for TSTORE/SSTORE collision triage",
                "why": reason,
                "reason": reason,
                "code": source_line_text(site_file, site_line),
                "conditions": conditions,
                "evidence": {
                    "affected_versions": affected_versions,
                    "compiler_version": version_evidence,
                },
            }
        )

    findings = dedupe_findings(findings)
    return {
        "schema": SCHEMA,
        "detector": {"id": DETECTOR, "substrate": "regex-heuristic", "class": "SOL-2026-1"},
        "target": str(target),
        "status": "review-needed" if findings else "pass",
        "summary": summarize(findings, len(sol_files), conditions),
        "findings": findings,
        "errors": [],
        "metadata": {
            "scanner": "solc-tstore-sstore-collision-audit",
            "target": str(target),
            "conditions": conditions,
            "affected_versions": affected_versions,
            "safe_versions": safe_versions,
            "compiler_version": version_evidence,
            "files": file_records,
            "dedup_key": ["rule", "site"],
            "legacy_top_level_keys": [
                "affected_versions",
                "conditions",
                "files",
                "findings",
                "safe_versions",
                "scanner",
                "target",
            ],
        },
    }


def finding_site(
    cleared_same_type_pairs: list[dict[str, Any]],
    transient_vars: list[Variable],
    persistent_vars: list[Variable],
    sol_files: list[Path],
    target: Path,
) -> tuple[str, int]:
    if cleared_same_type_pairs:
        first_pair = cleared_same_type_pairs[0]
        return str(first_pair["file"]), int(first_pair["line"])
    if transient_vars:
        first_var = transient_vars[0]
        return first_var.file, first_var.line
    if persistent_vars:
        first_var = persistent_vars[0]
        return first_var.file, first_var.line
    if sol_files:
        return str(sol_files[0]), 1
    return str(target), 1


def dedupe_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        key = (str(finding.get("rule") or finding.get("id")), str(finding.get("site")))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


def summarize(findings: list[dict[str, Any]], files_scanned: int, conditions: dict[str, bool]) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "files_scanned": files_scanned,
        "findings": len(findings),
        "conditions_true": sum(1 for value in conditions.values() if value),
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
    }
    for finding in findings:
        severity = str(finding.get("severity", "")).upper()
        if severity in summary:
            summary[severity] += 1
    return summary


def error_result(target: Path, message: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "detector": {"id": DETECTOR, "substrate": "regex-heuristic", "class": "SOL-2026-1"},
        "target": str(target),
        "status": "error",
        "summary": {
            "files_scanned": 0,
            "findings": 0,
            "errors": 1,
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
        },
        "findings": [],
        "errors": [message],
        "metadata": {
            "scanner": "solc-tstore-sstore-collision-audit",
            "target": str(target),
            "conditions": {},
            "affected_versions": [],
            "safe_versions": [],
            "compiler_version": {},
            "files": [],
            "dedup_key": ["rule", "site"],
            "legacy_top_level_keys": [
                "affected_versions",
                "conditions",
                "files",
                "findings",
                "safe_versions",
                "scanner",
                "target",
            ],
        },
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Detect solc via-IR TSTORE/SSTORE collision risk.")
    parser.add_argument("target", help="Solidity file or project directory")
    args = parser.parse_args(argv)
    target = Path(args.target).resolve()
    if not target.exists():
        result = display_paths(error_result(target, f"target does not exist: {target}"), target, args.target)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 2
    result = analyze(target)
    if result["summary"]["files_scanned"] == 0:
        result = error_result(target, "no Solidity files found")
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
