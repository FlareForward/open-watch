#!/usr/bin/env python3
"""Build a property-lens coverage worksheet for Solidity fuzz harnesses."""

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
FUNCTION_RE = re.compile(r"\bfunction\s+((?:echidna_|invariant_|property_|fuzz_)[A-Za-z0-9_]*)\s*\(")
COMMENT_RE = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/")
SKIP_PARTS = {".git", "node_modules", "lib", "out", "cache", "artifacts", "broadcast"}

# Each row condenses the lens heading and its question into terms likely to appear
# in a harness property name or the comment that explains it.
LENS_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Conservation / Accounting", ("conservation", "accounting", "reconcile", "balance", "ghost total")),
    ("Monotonicity", ("monotonic", "only increase", "only decrease", "counter", "accumulator", "nonce")),
    ("Access Control", ("access control", "authorized", "unauthorized", "privileged", "owner", "role")),
    ("Solvency / Collateralization", ("solvency", "solvent", "collateral", "liabilit", "backed")),
    ("Round Trip", ("round trip", "round_trip", "enter then exit", "deposit then withdraw", "reversib")),
    ("State-Machine Legality", ("state machine", "state_machine", "transition", "impossible status", "legality")),
    ("Arithmetic Bounds / In-Domain Safety", ("arithmetic", "bounds", "in domain", "overflow", "underflow", "precision")),
    ("Idempotency / Replay", ("idempot", "replay", "repeat", "twice", "additional effect")),
    ("Differential / Reference Model", ("differential", "reference model", "reference_model", "matches model", "compare")),
    ("Pause / Emergency", ("pause", "paused", "emergency", "shutdown", "circuit breaker")),
    ("Oracle / Time Freshness", ("oracle", "freshness", "stale", "future timestamp", "updated at")),
    ("Fee / Rounding Direction", ("fee", "rounding", "dust", "round down", "round up")),
)


def solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    if not target.is_dir():
        return []
    return sorted(
        path
        for path in target.rglob("*.sol")
        if path.is_file() and not any(part in SKIP_PARTS for part in path.parts)
    )


def configured_directories(target: Path) -> set[Path]:
    if not target.is_dir():
        return set()
    configs = [*target.rglob("echidna.yaml"), *target.rglob("medusa.json")]
    return {path.parent.resolve() for path in configs if path.is_file()}


def harness_sources(target: Path) -> list[tuple[Path, list[str], str]]:
    configured = configured_directories(target)
    sources: list[tuple[Path, list[str], str]] = []
    for path in solidity_files(target):
        text = path.read_text(encoding="utf-8", errors="replace")
        functions = FUNCTION_RE.findall(text)
        beside_config = any(parent == path.parent.resolve() for parent in configured)
        if functions or beside_config:
            comments = " ".join(COMMENT_RE.findall(text))
            sources.append((path, functions, comments))
    return sources


def build_report(target: Path) -> dict[str, Any]:
    sources = harness_sources(target)
    if not sources:
        return {
            "schema": SCHEMA,
            "detector": "ultrafuzz-invariant-harness-methodology",
            "target": str(target),
            "status": "error",
            "harness_sources": [],
            "lenses": [],
            "findings": [],
            "errors": ["no Echidna or Medusa harness source found"],
        }

    corpus = " ".join(
        part
        for _, functions, comments in sources
        for part in [*functions, comments]
    ).casefold()
    lenses: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for name, keywords in LENS_KEYWORDS:
        matched = [keyword for keyword in keywords if keyword.casefold() in corpus]
        covered = bool(matched)
        row = {"lens": name, "covered": covered, "matched_keywords": matched}
        lenses.append(row)
        if not covered:
            findings.append(
                {
                    "severity": "review",
                    "lens": name,
                    "message": (
                        f"The fuzz harness has no property name or comment that mentions the {name} "
                        "invariant lens."
                    ),
                }
            )

    return {
        "schema": SCHEMA,
        "detector": "ultrafuzz-invariant-harness-methodology",
        "target": str(target),
        "status": "review",
        "harness_sources": [str(path) for path, _, _ in sources],
        "lenses": lenses,
        "findings": findings,
        "errors": [],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Folder containing a Solidity fuzz harness")
    args = parser.parse_args(argv)
    target = Path(args.target).expanduser().resolve()
    report = display_paths(build_report(target), target, args.target)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 2 if report["status"] == "error" else 0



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
