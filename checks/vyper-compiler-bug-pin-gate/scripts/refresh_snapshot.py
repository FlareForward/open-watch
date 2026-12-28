#!/usr/bin/env python3
"""Normalize a Vyper GitHub security-advisory snapshot; fetch only on request."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence


FETCH_DATE = "2026-10-16"
SOURCE_URL = "https://api.github.com/repos/vyperlang/vyper/security-advisories"
CHECK_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = CHECK_ROOT / "data" / "advisories.json"
UNPATCHED = "none as of 2026-10-16"


# These greps are limited to advisory bodies reviewed in full during this build.
# They are triage hints only and never decide whether an advisory is reported.
CONSTRUCT_CHECKS: Dict[str, Dict[str, Any]] = {
    "GHSA-6j9c-gvcw-74fj": {
        "description": "ternary branch containing msg.value | K or len(msg.data) | K",
        "mode": "all",
        "patterns": [
            r"(?:msg\.value|len\s*\(\s*msg\.data\s*\))\s*\|\s*(?:0x[0-9a-fA-F]+|[1-9][0-9]*)",
            r"\bif\b[^\n]+\belse\b",
        ],
    },
    "GHSA-cw3h-xwxq-8cx2": {
        "description": "ternary expression involving nested DynArray declarations",
        "mode": "all",
        "patterns": [r"DynArray\s*\[\s*DynArray\s*\[", r"\bif\b[^\n]+\belse\b"],
    },
    "GHSA-2489-32vh-8rrc": {
        "description": "imported module used with constants or default arguments",
        "mode": "all",
        "patterns": [
            r"^\s*(?:from\s+[A-Za-z_][\w.]*\s+import\b|import\s+[A-Za-z_][\w.]*)",
            r"(?:constant\s*\(|^\s*def\s+\w+\s*\([^)]*=)",
        ],
    },
    "GHSA-fxg7-4wqg-c8gh": {
        "description": "create_from_blueprint call",
        "mode": "any",
        "patterns": [r"\bcreate_from_blueprint\s*\("],
    },
    "GHSA-r3c7-7xwm-6vfw": {
        "description": "UTF-8 BOM or non-ASCII source character",
        "mode": "any",
        "patterns": [r"\ufeff", r"[^\x00-\x7f]"],
    },
    "GHSA-wvx7-39qj-2g9v": {
        "description": "one of the eight advisory-listed line-separator characters",
        "mode": "any",
        "patterns": [r"[\u000b\u000c\u001c\u001d\u001e\u0085\u2028\u2029]"],
    },
}


class RefreshError(Exception):
    pass


def fetch_raw() -> bytes:
    """Fetch only after the caller has explicitly selected --fetch."""
    import urllib.request

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "vyper-compiler-bug-pin-gate-refresh",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    request = urllib.request.Request(
        SOURCE_URL + "?per_page=100", headers=headers, method="GET"
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def load_raw(raw: bytes) -> List[Dict[str, Any]]:
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RefreshError("raw snapshot is not valid UTF-8 JSON: %s" % exc)
    if not isinstance(payload, list) or not payload:
        raise RefreshError("raw snapshot must be a non-empty JSON array")
    if not all(isinstance(item, dict) for item in payload):
        raise RefreshError("every raw advisory must be an object")
    return payload


def normalize(raw: bytes, raw_name: str) -> Dict[str, Any]:
    records = load_raw(raw)
    advisories: List[Dict[str, Any]] = []
    seen = set()
    for index, record in enumerate(records):
        advisory_id = record.get("ghsa_id")
        if not isinstance(advisory_id, str) or not advisory_id:
            raise RefreshError("raw advisory %d has no ghsa_id" % index)
        if advisory_id in seen:
            raise RefreshError("duplicate advisory id %s" % advisory_id)
        seen.add(advisory_id)

        vulnerabilities = record.get("vulnerabilities")
        if not isinstance(vulnerabilities, list) or not vulnerabilities:
            raise RefreshError("%s has no vulnerability ranges" % advisory_id)
        ranges = []
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                raise RefreshError("%s has a malformed vulnerability" % advisory_id)
            package = vulnerability.get("package") or {}
            if package.get("ecosystem") != "pip" or package.get("name") != "vyper":
                continue
            expression = vulnerability.get("vulnerable_version_range")
            if not isinstance(expression, str) or not expression.strip():
                raise RefreshError("%s has an empty vulnerable range" % advisory_id)
            patched = vulnerability.get("patched_versions")
            if patched is None:
                raise RefreshError("%s has no patched_versions field" % advisory_id)
            patched_text = str(patched).strip() or UNPATCHED
            ranges.append(
                {
                    "range": expression.strip(),
                    "patched_version": patched_text,
                }
            )
        if not ranges:
            raise RefreshError("%s has no pip/vyper ranges" % advisory_id)

        required = {
            "summary": record.get("summary"),
            "severity": record.get("severity"),
            "html_url": record.get("html_url"),
            "published_at": record.get("published_at"),
        }
        missing = [name for name, value in required.items() if not isinstance(value, str) or not value]
        if missing:
            raise RefreshError("%s lacks %s" % (advisory_id, ", ".join(missing)))

        advisories.append(
            {
                "id": advisory_id,
                "summary": required["summary"],
                "severity": required["severity"],
                "source_url": required["html_url"],
                "published_at": required["published_at"],
                "fetch_date": FETCH_DATE,
                "vulnerable_ranges": ranges,
                "construct_check": CONSTRUCT_CHECKS.get(advisory_id),
            }
        )

    advisories.sort(key=lambda item: (item["published_at"], item["id"]), reverse=True)
    return {
        "schema_version": 1,
        "snapshot": {
            "source_url": SOURCE_URL,
            "fetch_date": FETCH_DATE,
            "raw_file": raw_name,
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
            "entry_count": len(advisories),
            "note": "This dated snapshot is not exhaustive.",
        },
        "advisories": advisories,
    }


def write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(rendered, encoding="utf-8")
    temporary.replace(path)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Normalize a local Vyper advisory snapshot; fetch only with --fetch."
    )
    parser.add_argument("raw_path", help="raw snapshot path to read, or to write with --fetch")
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
        help="normalized output path (default: data/advisories.json)",
    )
    parser.add_argument(
        "--fetch",
        action="store_true",
        help="explicitly fetch the GitHub API snapshot into raw_path before normalizing",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    raw_path = Path(args.raw_path).expanduser().resolve()
    output_path = Path(args.output).expanduser().resolve()
    try:
        if args.fetch:
            raw = fetch_raw()
            load_raw(raw)
            raw_path.parent.mkdir(parents=True, exist_ok=True)
            raw_path.write_bytes(raw)
        else:
            try:
                raw = raw_path.read_bytes()
            except OSError as exc:
                raise RefreshError("cannot read %s: %s" % (raw_path, exc))
        payload = normalize(raw, raw_path.name)
        write_json(output_path, payload)
        print(
            "normalized %d advisories from %s into %s"
            % (payload["snapshot"]["entry_count"], raw_path, output_path)
        )
        return 0
    except (OSError, RefreshError) as exc:
        print("refresh error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
