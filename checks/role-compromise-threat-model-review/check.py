#!/usr/bin/env python3
"""Enumerate privilege gates in a Solidity tree."""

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


SCHEMA = "openwatch.findings.v1"
SKIP_DIRS = {".git", "cache", "lib", "node_modules", "out", "script", "test"}
ROLE_CONST = re.compile(
    r"bytes32\s+(?:public|internal|private)?\s*constant\s+([A-Z0-9_]*ROLE)\s*=\s*keccak256"
)
FUNCTION = re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(")
ONLY_ROLE = re.compile(r"onlyRole\s*\(\s*([A-Za-z0-9_.]+)\s*\)")
ONLY_MODIFIER = re.compile(r"\bonly([A-Z]\w*)\b")
SENDER_GUARD = re.compile(
    r"msg\.sender\s*!=\s*([A-Za-z_]\w*)|"
    r"require\s*\(\s*msg\.sender\s*==\s*([A-Za-z_]\w*)"
)


def strip_comments(source: str) -> str:
    source = re.sub(
        r"/\*.*?\*/",
        lambda match: "\n" * match.group(0).count("\n"),
        source,
        flags=re.DOTALL,
    )
    return re.sub(r"//[^\n]*", "", source)


def matching_block(source: str, start: int) -> tuple[str, int]:
    opening = source.find("{", start)
    if opening < 0:
        return "", len(source)
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[opening + 1 : index], index
    return source[opening + 1 :], len(source)


def parameter_end(source: str, start: int) -> int:
    opening = source.find("(", start)
    if opening < 0:
        return start
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == "(":
            depth += 1
        elif source[index] == ")":
            depth -= 1
            if depth == 0:
                return index + 1
    return len(source)


def scan_file(path: Path, root: Path) -> tuple[set[str], list[dict[str, Any]]]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    source = strip_comments(raw)
    contract = path.stem
    roles = set(ROLE_CONST.findall(source))
    rows: list[dict[str, Any]] = []

    for match in FUNCTION.finditer(source):
        name = match.group(1)
        after_parameters = parameter_end(source, match.start())
        opening = source.find("{", after_parameters)
        semicolon = source.find(";", after_parameters)
        if opening < 0 or (semicolon >= 0 and semicolon < opening):
            continue
        header = source[match.start() : opening]
        if not re.search(r"\b(?:external|public)\b", header):
            continue
        if re.search(r"\b(?:view|pure)\b", header):
            continue

        body, _ = matching_block(source, after_parameters)
        gates = [f"ROLE:{value.split('.')[-1]}" for value in ONLY_ROLE.findall(header)]
        gates.extend(
            f"MOD:only{value}"
            for value in ONLY_MODIFIER.findall(header)
            if value != "Role"
        )
        for left, right in SENDER_GUARD.findall(body[:400]):
            gates.append(f"SENDER:{left or right}")
        if not gates:
            gates = ["PERMISSIONLESS"]

        rows.append(
            {
                "contract": contract,
                "function": name,
                "gates": sorted(set(gates)),
                "payable": bool(re.search(r"\bpayable\b", header)),
                "line": source.count("\n", 0, match.start()) + 1,
                "file": str(path.relative_to(root)),
                "why": (
                    f"State-changing entry point `{name}` has no visible privilege gate, so its "
                    "threat model must decide whether unrestricted callers are intended."
                ),
            }
        )
    return roles, rows


def collect_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    if not target.is_dir():
        return []
    return sorted(
        path
        for path in target.rglob("*.sol")
        if not any(part in SKIP_DIRS for part in path.relative_to(target).parts[:-1])
    )


def build_report(target: Path) -> dict[str, Any]:
    files = collect_files(target)
    if not files:
        return {
            "schema": SCHEMA,
            "status": "error",
            "target": str(target),
            "files_scanned": 0,
            "gates": [],
            "entry_points_per_gate": {},
            "permissionless": [],
            "role_constants": [],
            "findings": [],
            "errors": ["no Solidity files found"],
        }

    root = target if target.is_dir() else target.parent
    all_roles: set[str] = set()
    all_rows: list[dict[str, Any]] = []
    errors: list[str] = []
    for path in files:
        try:
            roles, rows = scan_file(path, root)
        except OSError as exc:
            errors.append(f"could not read {path}: {exc}")
            continue
        all_roles.update(roles)
        all_rows.extend(rows)

    by_gate: dict[str, list[dict[str, Any]]] = {}
    for row in all_rows:
        for gate in row["gates"]:
            by_gate.setdefault(gate, []).append(row)
    for rows in by_gate.values():
        rows.sort(key=lambda row: (row["file"], row["line"], row["function"]))

    permissionless = by_gate.get("PERMISSIONLESS", [])
    status = "error" if errors else ("review" if permissionless else "pass")
    return {
        "schema": SCHEMA,
        "status": status,
        "target": str(target),
        "files_scanned": len(files),
        "gates": sorted(by_gate),
        "entry_points_per_gate": by_gate,
        "permissionless": permissionless,
        "role_constants": sorted(all_roles),
        "findings": permissionless,
        "errors": errors,
    }


def markdown_report(report: dict[str, Any]) -> str:
    lines = [
        "# Role Compromise Threat Model Worksheet",
        "",
        "Every section below is a question, not an answer. Complete it by hand.",
        "",
        f"- Declared role constants: {', '.join(report['role_constants']) or '(none found)'}",
        f"- State-changing external or public entry points: "
        f"{sum(len(rows) for rows in report['entry_points_per_gate'].values())}",
        f"- Distinct privilege gates: {len(report['gates'])}",
    ]
    for gate in sorted(report["gates"], key=lambda value: (value == "PERMISSIONLESS", value)):
        rows = report["entry_points_per_gate"][gate]
        lines.extend(
            [
                "",
                f"## Gate: `{gate}` ({len(rows)} entry point(s))",
                "",
                "| Contract | Function | Payable | Location |",
                "|---|---|---|---|",
            ]
        )
        for row in rows:
            lines.append(
                f"| {row['contract']} | `{row['function']}` | "
                f"{'yes' if row['payable'] else ''} | {row['file']}:{row['line']} |"
            )
        lines.extend(
            [
                "",
                "1. What is the maximum value this gate can extract in one transaction and per rolling window?",
                "2. Is compromise a bounded leak or an unlimited drain?",
                "3. What detects misuse, and how quickly?",
                "4. What stops misuse after detection, and can this gate block that response?",
                "5. Is this gate held by a different identity from every other gate?",
            ]
        )
    lines.extend(
        [
            "",
            "## Cross-gate combination check",
            "",
            "For every pair of gates assigned to one identity, record what the combination enables.",
            "",
            "| Address or identity | Gates held | Combined worst case | Distinct-key rule enforced in code? |",
            "|---|---|---|---|",
            "|  |  |  |  |",
            "",
        ]
    )
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity file or directory to scan")
    parser.add_argument("--markdown", action="store_true", help="print the Markdown worksheet")
    parser.add_argument("--out", help="write the Markdown worksheet to exactly this path")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    target = Path(args.target).expanduser().resolve()
    report = display_paths(build_report(target), target, args.target)
    if report["status"] == "error":
        print(json.dumps(report, indent=2, sort_keys=True))
        return 2

    if args.out:
        output = Path(args.out).expanduser()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(markdown_report(report), encoding="utf-8")
    elif args.markdown:
        print(markdown_report(report))
    else:
        print(json.dumps(report, indent=2, sort_keys=True))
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
    sys.exit(main())
