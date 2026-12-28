#!/usr/bin/env python3
"""Offline, read-only Vyper compiler advisory pin gate."""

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
from functools import total_ordering
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


CHECK_ROOT = Path(__file__).resolve().parent
SNAPSHOT_PATH = CHECK_ROOT / "data" / "advisories.json"
UNPATCHED = "none as of 2026-10-16"
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "build",
    "dist",
    "out",
    "cache",
    "target",
    "__pycache__",
}
VERSION_FILES = {".vyper-version", "vyper-version", "vyper.version"}
APE_FILES = {"ape-config.yaml", "ape-config.yml"}
CONFIG_FILES = VERSION_FILES | APE_FILES | {"pyproject.toml", "foundry.toml"}
VERSION_TOKEN = r"v?[0-9]+\.[0-9]+\.[0-9]+(?:(?:a|alpha|b|beta|rc)[0-9]+)?"


class DetectorError(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


@total_ordering
@dataclass(frozen=True)
class Version:
    major: int
    minor: int
    patch: int
    phase: str = "final"
    phase_number: int = 0

    @classmethod
    def parse(cls, value: str, require_triplet: bool = False) -> "Version":
        text = value.strip()
        match = re.fullmatch(
            r"v?([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?"
            r"(?:(a|alpha|b|beta|rc)([0-9]+))?",
            text,
            re.IGNORECASE,
        )
        if not match:
            raise ValueError("unsupported Vyper version %r" % value)
        major, minor, patch, phase, phase_number = match.groups()
        if require_triplet and (minor is None or patch is None):
            raise ValueError("an exact pin requires major.minor.patch: %r" % value)
        normalized_phase = (phase or "final").lower()
        normalized_phase = {"alpha": "a", "beta": "b"}.get(
            normalized_phase, normalized_phase
        )
        return cls(
            int(major),
            int(minor or 0),
            int(patch or 0),
            normalized_phase,
            int(phase_number or 0),
        )

    def comparison_key(self) -> Tuple[int, int, int, int, int]:
        phase_rank = {"a": 0, "b": 1, "rc": 2, "final": 3}
        return (
            self.major,
            self.minor,
            self.patch,
            phase_rank[self.phase],
            self.phase_number,
        )

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self.comparison_key() < other.comparison_key()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return False
        return self.comparison_key() == other.comparison_key()

    def __str__(self) -> str:
        suffix = "" if self.phase == "final" else "%s%d" % (self.phase, self.phase_number)
        return "%d.%d.%d%s" % (self.major, self.minor, self.patch, suffix)


@dataclass
class Pin:
    version: Version
    sources: List[str]


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise DetectorError("INPUT_UNREADABLE", "%s: %s" % (path, exc))


def is_requirements_file(name: str) -> bool:
    lowered = name.lower()
    return lowered.startswith("requirements") and lowered.endswith(".txt")


def is_candidate_file(path: Path) -> bool:
    return (
        path.suffix.lower() == ".vy"
        or path.name in CONFIG_FILES
        or is_requirements_file(path.name)
    )


def collect_files(target: Path) -> List[Path]:
    if not target.exists():
        raise DetectorError("INPUT_UNREADABLE", "%s does not exist" % target)
    if target.is_file():
        if target.is_symlink():
            raise DetectorError("INPUT_UNREADABLE", "%s is a symbolic link" % target)
        return [target]
    if not target.is_dir():
        raise DetectorError("INPUT_UNREADABLE", "%s is not a regular file or directory" % target)

    files: List[Path] = []
    try:
        for directory, dirnames, filenames in os.walk(str(target), followlinks=False):
            dirnames[:] = sorted(
                name
                for name in dirnames
                if name not in SKIP_DIRS and not (Path(directory) / name).is_symlink()
            )
            for filename in sorted(filenames):
                path = Path(directory) / filename
                if is_candidate_file(path) and path.is_file() and not path.is_symlink():
                    files.append(path)
    except OSError as exc:
        raise DetectorError("INPUT_UNREADABLE", "%s: %s" % (target, exc))
    return files


def load_snapshot() -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    try:
        raw = SNAPSHOT_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        raise DetectorError("SNAPSHOT_UNREADABLE", "%s: %s" % (SNAPSHOT_PATH, exc))
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DetectorError("SNAPSHOT_INVALID_JSON", str(exc))
    if not isinstance(payload, dict):
        raise DetectorError("SNAPSHOT_SCHEMA", "snapshot root must be an object")
    metadata = payload.get("snapshot")
    advisories = payload.get("advisories")
    if not isinstance(metadata, dict) or not isinstance(advisories, list) or not advisories:
        raise DetectorError("SNAPSHOT_EMPTY", "snapshot metadata and advisories are required")
    required_metadata = ("source_url", "fetch_date", "entry_count", "note", "raw_sha256")
    if any(metadata.get(field) in (None, "") for field in required_metadata):
        raise DetectorError("SNAPSHOT_SCHEMA", "snapshot metadata is incomplete")
    if metadata.get("entry_count") != len(advisories):
        raise DetectorError(
            "SNAPSHOT_SCHEMA",
            "entry_count %r does not match %d advisories"
            % (metadata.get("entry_count"), len(advisories)),
        )
    seen = set()
    for index, advisory in enumerate(advisories):
        if not isinstance(advisory, dict):
            raise DetectorError("SNAPSHOT_SCHEMA", "advisory %d is not an object" % index)
        for field in (
            "id",
            "summary",
            "severity",
            "source_url",
            "fetch_date",
            "vulnerable_ranges",
        ):
            if advisory.get(field) in (None, ""):
                raise DetectorError(
                    "SNAPSHOT_SCHEMA", "advisory %d lacks %s" % (index, field)
                )
        advisory_id = advisory["id"]
        if advisory_id in seen:
            raise DetectorError("SNAPSHOT_SCHEMA", "duplicate advisory id %s" % advisory_id)
        seen.add(advisory_id)
        ranges = advisory["vulnerable_ranges"]
        if not isinstance(ranges, list) or not ranges:
            raise DetectorError("SNAPSHOT_SCHEMA", "%s has no ranges" % advisory_id)
        for item in ranges:
            if not isinstance(item, dict) or not item.get("range") or not item.get(
                "patched_version"
            ):
                raise DetectorError(
                    "SNAPSHOT_SCHEMA", "%s has a malformed range" % advisory_id
                )
            try:
                validate_range(str(item["range"]))
            except ValueError as exc:
                raise DetectorError("SNAPSHOT_SCHEMA", "%s: %s" % (advisory_id, exc))
    return metadata, advisories


def validate_range(expression: str) -> None:
    clauses = [part.strip() for part in expression.split(",")]
    if not clauses or any(not clause for clause in clauses):
        raise ValueError("empty range clause in %r" % expression)
    for clause in clauses:
        match = re.fullmatch(r"(<=|>=|<|>|==|=)?\s*(\S+)", clause)
        if not match:
            raise ValueError("unsupported range clause %r" % clause)
        Version.parse(match.group(2))


def version_matches(version: Version, expression: str) -> bool:
    validate_range(expression)
    for clause in expression.split(","):
        match = re.fullmatch(r"\s*(<=|>=|<|>|==|=)?\s*(\S+)\s*", clause)
        if not match:
            raise ValueError("unsupported range clause %r" % clause)
        comparison = match.group(1) or "=="
        bound = Version.parse(match.group(2))
        comparisons = {
            "<": version < bound,
            "<=": version <= bound,
            ">": version > bound,
            ">=": version >= bound,
            "=": version == bound,
            "==": version == bound,
        }
        if not comparisons[comparison]:
            return False
    return True


def exact_version(value: str) -> Optional[Version]:
    cleaned = value.strip().strip('"\'')
    if cleaned.startswith("==="):
        cleaned = cleaned[3:].strip()
    elif cleaned.startswith("=="):
        cleaned = cleaned[2:].strip()
    if not re.fullmatch(VERSION_TOKEN, cleaned, re.IGNORECASE):
        return None
    try:
        return Version.parse(cleaned, require_triplet=True)
    except ValueError:
        return None


def add_pin(found: List[Tuple[Version, str]], candidate: str, source: Path) -> None:
    version = exact_version(candidate)
    if version is not None:
        found.append((version, str(source)))


def parse_vyper_source(path: Path, text: str, found: List[Tuple[Version, str]]) -> None:
    for match in re.finditer(r"(?m)^\s*#\s*(?:@version|pragma\s+version)\s+([^\s#]+)", text):
        add_pin(found, match.group(1), path)


def parse_requirements(path: Path, text: str, found: List[Tuple[Version, str]]) -> None:
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        match = re.match(
            r"^vyper(?:\[[^]]+\])?\s*={2,3}\s*(%s)(?:\s*;.*)?$" % VERSION_TOKEN,
            line,
            re.IGNORECASE,
        )
        if match:
            add_pin(found, match.group(1), path)


def parse_pyproject(path: Path, text: str, found: List[Tuple[Version, str]]) -> None:
    patterns = [
        r"(?im)^\s*vyper\s*=\s*[\"'](?:==={0,1})?\s*(%s)[\"']" % VERSION_TOKEN,
        r"(?i)[\"']vyper(?:\[[^]]+\])?\s*={2,3}\s*(%s)(?:\s*;[^\"']*)?[\"']"
        % VERSION_TOKEN,
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, text):
            add_pin(found, match.group(1), path)


def parse_ape(path: Path, text: str, found: List[Tuple[Version, str]]) -> None:
    lines = text.splitlines()
    for index, raw_line in enumerate(lines):
        match = re.match(r"^(\s*)vyper\s*:\s*(.*)$", raw_line, re.IGNORECASE)
        if not match:
            continue
        indent = len(match.group(1).expandtabs(8))
        inline = re.search(r"\bversion\s*:\s*[\"']?(%s)" % VERSION_TOKEN, match.group(2))
        if inline:
            add_pin(found, inline.group(1), path)
        for child in lines[index + 1 :]:
            if not child.strip():
                continue
            child_indent = len(child) - len(child.lstrip(" \t"))
            if child_indent <= indent:
                break
            version_match = re.match(
                r"^\s*version\s*:\s*[\"']?(%s)[\"']?\s*(?:#.*)?$" % VERSION_TOKEN,
                child,
                re.IGNORECASE,
            )
            if version_match:
                add_pin(found, version_match.group(1), path)


def parse_foundry(path: Path, text: str, found: List[Tuple[Version, str]]) -> None:
    pattern = (
        r"(?im)^\s*(?:vyper_version|vyper-version|vyper)\s*=\s*"
        r"(?:\{[^\n]*?version\s*=\s*)?[\"']?(%s)" % VERSION_TOKEN
    )
    for match in re.finditer(pattern, text):
        add_pin(found, match.group(1), path)


def has_vyper_config(path: Path, text: str) -> bool:
    if path.name in VERSION_FILES:
        return True
    if is_requirements_file(path.name) or path.name == "pyproject.toml":
        return bool(re.search(r"\bvyper(?:\b|\[)", text, re.IGNORECASE))
    if path.name in APE_FILES:
        return bool(re.search(r"(?m)^\s*vyper\s*:", text, re.IGNORECASE))
    if path.name == "foundry.toml":
        return bool(re.search(r"(?im)^\s*vyper(?:_version|-version)?\s*=", text))
    return False


def discover_pins(files: Sequence[Path]) -> Tuple[List[Pin], bool, List[str]]:
    found: List[Tuple[Version, str]] = []
    vyper_sources: List[str] = []
    config_present = False
    for path in files:
        text = read_text(path)
        if path.suffix.lower() == ".vy":
            vyper_sources.append(text)
            parse_vyper_source(path, text, found)
        elif path.name in VERSION_FILES:
            config_present = True
            add_pin(found, text.strip(), path)
        elif is_requirements_file(path.name):
            config_present = config_present or has_vyper_config(path, text)
            parse_requirements(path, text, found)
        elif path.name == "pyproject.toml":
            config_present = config_present or has_vyper_config(path, text)
            parse_pyproject(path, text, found)
        elif path.name in APE_FILES:
            config_present = config_present or has_vyper_config(path, text)
            parse_ape(path, text, found)
        elif path.name == "foundry.toml":
            config_present = config_present or has_vyper_config(path, text)
            parse_foundry(path, text, found)

    grouped: Dict[Version, List[str]] = {}
    for version, source in found:
        grouped.setdefault(version, [])
        if source not in grouped[version]:
            grouped[version].append(source)
    pins = [Pin(version, grouped[version]) for version in sorted(grouped)]
    scope_present = bool(vyper_sources) or config_present
    return pins, scope_present, vyper_sources


def construct_result(
    advisory: Dict[str, Any], source_texts: Sequence[str]
) -> Dict[str, Any]:
    check = advisory.get("construct_check")
    if check is None:
        return {
            "status": "pin-affected, construct not checked",
            "description": None,
            "matched_patterns": [],
        }
    if not isinstance(check, dict):
        raise DetectorError(
            "SNAPSHOT_SCHEMA", "%s construct_check is malformed" % advisory.get("id")
        )
    patterns = check.get("patterns")
    mode = check.get("mode")
    if mode not in {"all", "any"} or not isinstance(patterns, list) or not patterns:
        raise DetectorError(
            "SNAPSHOT_SCHEMA", "%s construct_check is malformed" % advisory.get("id")
        )
    combined = "\n".join(source_texts)
    matches: List[str] = []
    try:
        for pattern in patterns:
            if re.search(str(pattern), combined, re.IGNORECASE | re.MULTILINE):
                matches.append(str(pattern))
    except re.error as exc:
        raise DetectorError(
            "SNAPSHOT_SCHEMA", "%s construct regex: %s" % (advisory.get("id"), exc)
        )
    present = len(matches) == len(patterns) if mode == "all" else bool(matches)
    status = (
        "pin-affected, construct possibly present"
        if present
        else "pin-affected, construct not found by cheap grep"
    )
    return {
        "status": status,
        "description": check.get("description"),
        "matched_patterns": matches,
    }


def unique_strings(values: Iterable[str]) -> List[str]:
    return list(dict.fromkeys(values))


def inspect(
    pins: Sequence[Pin],
    advisories: Sequence[Dict[str, Any]],
    source_texts: Sequence[str],
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for advisory in advisories:
        matched_pins = []
        flattened_ranges: List[Dict[str, str]] = []
        for pin in pins:
            pin_ranges = []
            for range_item in advisory["vulnerable_ranges"]:
                expression = str(range_item["range"])
                try:
                    matches = version_matches(pin.version, expression)
                except ValueError as exc:
                    raise DetectorError(
                        "SNAPSHOT_SCHEMA", "%s: %s" % (advisory["id"], exc)
                    )
                if matches:
                    item = {
                        "range": expression,
                        "patched_version": str(range_item["patched_version"]),
                    }
                    pin_ranges.append(item)
                    if item not in flattened_ranges:
                        flattened_ranges.append(item)
            if pin_ranges:
                matched_pins.append(
                    {
                        "version": str(pin.version),
                        "sources": pin.sources,
                        "matched_ranges": pin_ranges,
                    }
                )
        if not matched_pins:
            continue
        patched_versions = unique_strings(
            item["patched_version"] for item in flattened_ranges
        )
        findings.append(
            {
                "id": advisory["id"],
                "summary": advisory["summary"],
                "why": (
                    f"The published advisory says {advisory['summary']}, and the detected Vyper "
                    f"version(s) {', '.join(item['version'] for item in matched_pins)} are in its "
                    "affected range."
                ),
                "severity": advisory["severity"],
                "status": "PIN_AFFECTED",
                "vulnerable_ranges": [
                    item["range"] for item in advisory["vulnerable_ranges"]
                ],
                "matched_ranges": flattened_ranges,
                "patched_version": " | ".join(patched_versions),
                "source_url": advisory["source_url"],
                "fetch_date": advisory["fetch_date"],
                "matched_pins": matched_pins,
                "construct_check": construct_result(advisory, source_texts),
            }
        )
    return findings


def snapshot_report(metadata: Dict[str, Any], pins: Sequence[Pin]) -> Dict[str, Any]:
    return {
        "source_url": metadata["source_url"],
        "fetch_date": metadata["fetch_date"],
        "entry_count": metadata["entry_count"],
        "raw_sha256": metadata["raw_sha256"],
        "note": metadata["note"],
        "pins": [
            {"version": str(pin.version), "sources": pin.sources} for pin in pins
        ],
    }


def emit_json(
    status: str,
    findings: Sequence[Dict[str, Any]],
    errors: Sequence[Dict[str, str]],
    snapshot: Dict[str, Any],
) -> None:
    print(
        json.dumps(
            {
                "schema": "openwatch.findings.v1",
                "status": status,
                "findings": list(findings),
                "errors": list(errors),
                "snapshot": snapshot,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
    )


def emit_text_header(metadata: Dict[str, Any], target: Path) -> None:
    print(
        "SNAPSHOT fetch_date=%s entries=%s source=%s"
        % (metadata["fetch_date"], metadata["entry_count"], metadata["source_url"])
    )
    print("INPUT path=%s" % target)


def emit_text_findings(findings: Sequence[Dict[str, Any]]) -> None:
    for finding in findings:
        pins = ",".join(item["version"] for item in finding["matched_pins"])
        matched_ranges = " || ".join(
            "%s -> %s" % (item["range"], item["patched_version"])
            for item in finding["matched_ranges"]
        )
        print(
            "FINDING status=PIN_AFFECTED id=%s severity=%s pin=%s matched=%s"
            % (finding["id"], finding["severity"], pins, matched_ranges)
        )
        print(
            "DETAIL patched_version=%s fetch_date=%s source_url=%s"
            % (
                finding["patched_version"],
                finding["fetch_date"],
                finding["source_url"],
            )
        )
        print("RANGES vulnerable=%s" % " || ".join(finding["vulnerable_ranges"]))
        print("CONSTRUCT %s" % finding["construct_check"]["status"])


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check exact Vyper pins against an offline advisory snapshot."
    )
    parser.add_argument("target", help="repository directory or relevant project file")
    parser.add_argument(
        "--json", action="store_true", help="emit exactly one machine-readable JSON object"
    )
    parser.add_argument("--human", action="store_true", help="emit a readable text report")
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="exit 1 for affected or unresolved/empty Vyper scope",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    target = Path(args.target).expanduser().resolve()
    metadata: Dict[str, Any] = {
        "source_url": "unknown",
        "fetch_date": "unknown",
        "entry_count": 0,
        "raw_sha256": "unknown",
        "note": "Snapshot metadata unavailable because loading failed.",
    }
    try:
        metadata, advisories = load_snapshot()
        files = collect_files(target)
        pins, scope_present, source_texts = discover_pins(files)
        snapshot = snapshot_report(metadata, pins)
        if not scope_present:
            status = "NO_VYPER_FILES_FOUND"
            findings: List[Dict[str, Any]] = []
        elif not pins:
            status = "NO_PIN_FOUND"
            findings = []
        else:
            findings = inspect(pins, advisories, source_texts)
            status = "AFFECTED" if findings else "NOT_AFFECTED_BY_SNAPSHOT"

        findings = display_paths(findings, target, args.target)
        snapshot = display_paths(snapshot, target, args.target)
        for pin in pins:
            pin.sources = display_paths(pin.sources, target, args.target, "sources")
        if not args.human:
            emit_json(status, findings, [], snapshot)
        else:
            emit_text_header(metadata, target)
            for pin in pins:
                print(
                    "PIN version=%s sources=%s"
                    % (pin.version, ",".join(pin.sources))
                )
            emit_text_findings(findings)
            print("STATUS %s" % status)
            if status == "NO_VYPER_FILES_FOUND":
                print("MESSAGE no .vy files or Vyper-specific configuration were found; this is not an all-clear")
            elif status == "NO_PIN_FOUND":
                print("MESSAGE Vyper scope was found but no exact compiler pin was resolved; this is not an all-clear")
            elif status == "NOT_AFFECTED_BY_SNAPSHOT":
                print(
                    "MESSAGE no advisory range in the %s snapshot matched; this snapshot is not exhaustive"
                    % metadata["fetch_date"]
                )
            else:
                print(
                    "MESSAGE %d pin-affected advisories; construct greps are triage hints, not bytecode-behavior proof"
                    % len(findings)
                )
        if args.enforce and status != "NOT_AFFECTED_BY_SNAPSHOT":
            return 1
        return 0
    except DetectorError as exc:
        snapshot = snapshot_report(metadata, [])
        snapshot = display_paths(snapshot, target, args.target)
        detail = display_paths(exc.detail, target, args.target, "message")
        if not args.human:
            emit_json("ERROR", [], [{"code": exc.code, "message": detail}], snapshot)
        else:
            if metadata.get("fetch_date") != "unknown":
                emit_text_header(metadata, target)
            print("ERROR %s: %s" % (exc.code, detail))
            print("STATUS ERROR")
        return 2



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
