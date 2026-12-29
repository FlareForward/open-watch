#!/usr/bin/env python3
"""Offline, read-only solc compiler bug pin gate."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


FETCH_DATE = "2026-11-20"
SNAPSHOT_NAME = "solc-bugs-20261120.json"
CONFIRMED_RELEASE_CEILING = (0, 8, 39)
SNAPSHOT_STALE_AFTER_DAYS = 14
CHECK_ROOT = Path(__file__).resolve().parent
SNAPSHOT_PATH = CHECK_ROOT / "data" / SNAPSHOT_NAME

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "lib",
    "node_modules",
    "out",
    "cache",
    "artifacts",
    "build",
    "dist",
    "target",
}

EVM_ORDER = [
    "homestead",
    "tangerinewhistle",
    "spuriousdragon",
    "byzantium",
    "constantinople",
    "petersburg",
    "istanbul",
    "berlin",
    "london",
    "paris",
    "shanghai",
    "cancun",
    "prague",
    "osaka",
]
EVM_RANK = {name: index for index, name in enumerate(EVM_ORDER)}
EVM_ALIASES = {"merge": "paris"}

HANDOFFS = {
    "SOL-2026-1": "solc-tstore-sstore-collision-audit",
    "SOL-2026-5": "memory-bytes-element-delete-overclear-audit",
}

HARDHAT_CONFIG_NAMES = {
    "hardhat.config.js",
    "hardhat.config.cjs",
    "hardhat.config.mjs",
    "hardhat.config.ts",
}

PROJECT_BOUNDARY_MARKERS = (".git", ".hg", ".svn")


class DetectorError(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass(frozen=True, order=True)
class Version:
    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, value: str) -> "Version":
        match = re.search(r"(?<![0-9])([0-9]+)\.([0-9]+)\.([0-9]+)(?![0-9])", value)
        if not match:
            raise ValueError("not a semantic version: %r" % value)
        return cls(*(int(part) for part in match.groups()))

    def __str__(self) -> str:
        return "%d.%d.%d" % (self.major, self.minor, self.patch)

    def as_tuple(self) -> Tuple[int, int, int]:
        return (self.major, self.minor, self.patch)


@dataclass
class CompilerTarget:
    version: Version
    source: Path
    settings: Dict[str, Any]
    files: Tuple[Path, ...] = ()


def snapshot_age_days() -> int:
    today_text = os.environ.get("SNAPSHOT_TODAY")
    today = date.fromisoformat(today_text) if today_text else date.today()
    return (today - date.fromisoformat(FETCH_DATE)).days


def emit_header() -> None:
    print(
        "SNAPSHOT fetch_date=%s file=%s confirmed_release_ceiling=%s"
        % (
            FETCH_DATE,
            SNAPSHOT_NAME,
            ".".join(str(part) for part in CONFIRMED_RELEASE_CEILING),
        )
    )
    age_days = snapshot_age_days()
    print("SNAPSHOT_AGE_DAYS=%d" % age_days)
    if age_days > SNAPSHOT_STALE_AFTER_DAYS:
        print("REFRESH OVERDUE")


def os_error_reason(exc: OSError) -> str:
    return exc.strerror or type(exc).__name__


def safe_path_label(path: Path, base: Optional[Path] = None) -> str:
    """Return a relative or basename label without exposing private machine paths."""
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        return path.name or "target"
    if base is not None:
        try:
            resolved_base = base.resolve()
            if resolved_base.is_file():
                resolved_base = resolved_base.parent
            relative = resolved.relative_to(resolved_base).as_posix()
            if relative and relative != ".":
                return relative
        except (OSError, RuntimeError, ValueError):
            pass
    try:
        home = Path.home().resolve()
    except (OSError, RuntimeError):
        home = None
    if home is not None and resolved == home:
        return "target"
    try:
        cwd = Path.cwd().resolve()
        if home is not None:
            cwd_exposes_home = cwd == cwd.parent or (cwd != home and is_within(home, cwd))
        else:
            cwd_exposes_home = cwd == cwd.parent
        if not cwd_exposes_home:
            relative = resolved.relative_to(cwd).as_posix()
            if relative and relative != ".":
                return relative
    except (OSError, RuntimeError, ValueError):
        pass
    return path.name or "target"


def load_snapshot() -> List[Dict[str, Any]]:
    try:
        raw = SNAPSHOT_PATH.read_bytes()
    except OSError as exc:
        raise DetectorError(
            "SNAPSHOT_UNREADABLE",
            "%s: %s" % (SNAPSHOT_NAME, os_error_reason(exc)),
        )
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DetectorError("SNAPSHOT_INVALID_JSON", str(exc))
    if not isinstance(data, list) or not data:
        raise DetectorError("SNAPSHOT_EMPTY", "snapshot must be a non-empty JSON array")
    for index, bug in enumerate(data):
        if not isinstance(bug, dict):
            raise DetectorError("SNAPSHOT_SCHEMA", "record %d is not an object" % index)
        for field in ("uid", "name", "link", "fixed", "severity"):
            if not bug.get(field):
                raise DetectorError(
                    "SNAPSHOT_SCHEMA", "record %d lacks required field %s" % (index, field)
                )
    return data


def read_text(path: Path, base: Optional[Path] = None) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise DetectorError(
                "INPUT_UNREADABLE",
                "%s: %s" % (safe_path_label(path, base), os_error_reason(exc)),
            )
    except OSError as exc:
        raise DetectorError(
            "INPUT_UNREADABLE",
            "%s: %s" % (safe_path_label(path, base), os_error_reason(exc)),
        )


def collect_files(target: Path) -> List[Path]:
    label = safe_path_label(target)
    try:
        exists = target.exists()
    except OSError as exc:
        raise DetectorError("INPUT_UNREADABLE", "%s: %s" % (label, os_error_reason(exc)))
    if not exists:
        raise DetectorError("INPUT_UNREADABLE", "%s does not exist" % label)
    try:
        is_file = target.is_file()
    except OSError as exc:
        raise DetectorError("INPUT_UNREADABLE", "%s: %s" % (label, os_error_reason(exc)))
    if is_file:
        try:
            with target.open("rb"):
                pass
            if target.stat().st_size == 0:
                raise DetectorError("EMPTY_INPUT", "%s is empty" % label)
        except OSError as exc:
            raise DetectorError("INPUT_UNREADABLE", "%s: %s" % (label, os_error_reason(exc)))
        return [target]
    try:
        is_dir = target.is_dir()
    except OSError as exc:
        raise DetectorError("INPUT_UNREADABLE", "%s: %s" % (label, os_error_reason(exc)))
    if not is_dir:
        raise DetectorError("INPUT_UNREADABLE", "%s is not a regular file or directory" % label)

    files: List[Path] = []

    def handle_walk_error(exc: OSError) -> None:
        failed_path = Path(exc.filename) if exc.filename else target
        raise DetectorError(
            "INPUT_UNREADABLE",
            "%s: %s" % (safe_path_label(failed_path, target), os_error_reason(exc)),
        )

    try:
        for directory, dirnames, filenames in os.walk(
            str(target), followlinks=False, onerror=handle_walk_error
        ):
            dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
            for filename in sorted(filenames):
                path = Path(directory) / filename
                if path.is_file():
                    files.append(path)
    except OSError as exc:
        raise DetectorError("INPUT_UNREADABLE", "%s: %s" % (label, os_error_reason(exc)))
    if not files:
        raise DetectorError("EMPTY_INPUT", "%s contains no readable files" % label)
    try:
        if all(path.stat().st_size == 0 for path in files):
            raise DetectorError("EMPTY_INPUT", "%s contains only empty files" % label)
    except OSError as exc:
        failed_path = Path(exc.filename) if exc.filename else target
        raise DetectorError(
            "INPUT_UNREADABLE",
            "%s: %s" % (safe_path_label(failed_path, target), os_error_reason(exc)),
        )
    return files


def has_project_marker(directory: Path) -> bool:
    try:
        if (directory / "foundry.toml").is_file() or (directory / ".solc-version").is_file():
            return True
        return any(
            child.is_file() and child.name.startswith("hardhat.config.")
            for child in directory.iterdir()
        )
    except OSError as exc:
        raise DetectorError(
            "INPUT_UNREADABLE",
            "%s: %s" % (safe_path_label(directory), os_error_reason(exc)),
        )


def is_project_boundary(directory: Path) -> bool:
    for marker in PROJECT_BOUNDARY_MARKERS:
        try:
            if (directory / marker).exists():
                return True
        except OSError:
            return True
    return False


def is_within(path: Path, folder: Path) -> bool:
    try:
        path.resolve().relative_to(folder.resolve())
    except (OSError, RuntimeError, ValueError):
        return False
    return True


def resolve_scan_target(target: Path) -> Path:
    if not target.exists() or (target.is_file() and target.suffix.lower() != ".sol"):
        return target
    start = target.parent if target.is_file() else target
    directory = start
    try:
        home = Path.home().resolve()
    except (OSError, RuntimeError):
        home = None
    while True:
        try:
            if has_project_marker(directory):
                return directory
        except DetectorError:
            return target
        if is_project_boundary(directory):
            return target
        parent = directory.parent
        if parent == directory or (home is not None and (directory == home or parent == home)):
            return target
        directory = parent


def parse_bool(value: str) -> Optional[bool]:
    lowered = value.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return None


def normalize_evm(value: str) -> str:
    normalized = re.sub(r"[^a-z0-9]", "", value.lower())
    return EVM_ALIASES.get(normalized, normalized)


def base_settings(version: Version, solidity_texts: Sequence[str]) -> Dict[str, Any]:
    experimental_abi_v2 = any(
        re.search(r"pragma\s+experimental\s+ABIEncoderV2\s*;", text, re.IGNORECASE)
        for text in solidity_texts
    )
    abi_v2 = version >= Version(0, 8, 0) or experimental_abi_v2
    return {
        "viaIR": False,
        "optimizer": False,
        "yulOptimizer": False,
        "ABIEncoderV2": abi_v2,
        "evmVersion": None,
    }


def parse_foundry(
    path: Path, solidity_texts: Sequence[str], base: Optional[Path] = None
) -> List[CompilerTarget]:
    text = read_text(path, base)
    section = ""
    values: Dict[str, str] = {}
    for raw_line in text.splitlines():
        line = re.sub(r"\s+#.*$", "", raw_line).strip()
        if not line:
            continue
        section_match = re.match(r"^\[([^]]+)\]$", line)
        if section_match:
            section = section_match.group(1).strip().lower()
            continue
        if section not in ("", "profile.default", "profile.default.optimizer_details"):
            continue
        assignment = re.match(r"^([A-Za-z0-9_.-]+)\s*=\s*(.+?)\s*$", line)
        if assignment:
            key, value = assignment.groups()
            values[key.lower()] = value.strip()

    versions: List[Version] = []
    for key in ("solc_version", "solc"):
        raw = values.get(key)
        if raw:
            try:
                versions.append(Version.parse(raw))
            except ValueError:
                pass
    if not versions:
        return []

    targets: List[CompilerTarget] = []
    for version in sorted(set(versions)):
        settings = base_settings(version, solidity_texts)
        for key in ("via_ir", "viair"):
            if key in values:
                parsed = parse_bool(values[key])
                if parsed is not None:
                    settings["viaIR"] = parsed
        if "optimizer" in values:
            parsed = parse_bool(values["optimizer"])
            if parsed is not None:
                settings["optimizer"] = parsed
        settings["yulOptimizer"] = settings["optimizer"]
        for key in ("yul", "optimizer_details.yul"):
            if key in values:
                parsed = parse_bool(values[key])
                if parsed is not None:
                    settings["yulOptimizer"] = parsed
        for key in ("evm_version", "evmversion"):
            if key in values:
                match = re.search(r"[\"']([^\"']+)[\"']", values[key])
                if match:
                    settings["evmVersion"] = normalize_evm(match.group(1))
        targets.append(CompilerTarget(version, path, settings))
    return targets


def strip_js_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/|//[^\r\n]*", "", text, flags=re.DOTALL)


def parse_hardhat(
    path: Path, solidity_texts: Sequence[str], base: Optional[Path] = None
) -> List[CompilerTarget]:
    text = strip_js_comments(read_text(path, base))
    version_strings = re.findall(
        r"(?:\bsolidity\s*:\s*|\bversion\s*:\s*)[\"']([0-9]+\.[0-9]+\.[0-9]+)[\"']",
        text,
    )
    versions: List[Version] = []
    for value in version_strings:
        try:
            versions.append(Version.parse(value))
        except ValueError:
            pass
    if not versions:
        return []

    targets: List[CompilerTarget] = []
    for version in sorted(set(versions)):
        settings = base_settings(version, solidity_texts)
        via_ir = re.search(r"\bviaIR\s*:\s*(true|false)\b", text, re.IGNORECASE)
        if via_ir:
            settings["viaIR"] = via_ir.group(1).lower() == "true"
        optimizer = re.search(
            r"\boptimizer\s*:\s*\{.{0,2000}?\benabled\s*:\s*(true|false)\b",
            text,
            re.IGNORECASE | re.DOTALL,
        )
        if optimizer:
            settings["optimizer"] = optimizer.group(1).lower() == "true"
        settings["yulOptimizer"] = settings["optimizer"]
        yul = re.search(r"\byul\s*:\s*(true|false)\b", text, re.IGNORECASE)
        if yul:
            settings["yulOptimizer"] = yul.group(1).lower() == "true"
        evm = re.search(r"\bevmVersion\s*:\s*[\"']([^\"']+)[\"']", text)
        if evm:
            settings["evmVersion"] = normalize_evm(evm.group(1))
        targets.append(CompilerTarget(version, path, settings))
    return targets


def exact_pragma_version(text: str) -> Optional[Version]:
    for expression in re.findall(r"pragma\s+solidity\s+([^;]+);", text, re.IGNORECASE):
        expression = expression.strip()
        match = re.fullmatch(r"=?\s*([0-9]+\.[0-9]+\.[0-9]+)", expression)
        if match:
            return Version.parse(match.group(1))
    return None


def pragma_expression(text: str) -> Optional[str]:
    match = re.search(r"pragma\s+solidity\s+([^;]+);", text, re.IGNORECASE)
    return match.group(1).strip() if match else None


def discover_targets(
    files: Sequence[Path], base: Optional[Path] = None
) -> List[CompilerTarget]:
    solidity_files = [path for path in files if path.suffix.lower() == ".sol"]
    solidity_texts = [read_text(path, base) for path in solidity_files]
    targets: List[CompilerTarget] = []

    for path in files:
        if path.name == "foundry.toml":
            targets.extend(parse_foundry(path, solidity_texts, base))
        elif path.name in HARDHAT_CONFIG_NAMES:
            targets.extend(parse_hardhat(path, solidity_texts, base))

    if not targets:
        for path in files:
            if path.name in {".solc-version", "solc-version", "solc.version"}:
                text = read_text(path, base).strip()
                try:
                    version = Version.parse(text)
                except ValueError:
                    continue
                targets.append(CompilerTarget(version, path, base_settings(version, solidity_texts)))

    if not targets:
        for path, text in zip(solidity_files, solidity_texts):
            version = exact_pragma_version(text)
            if version is not None:
                targets.append(CompilerTarget(version, path, base_settings(version, solidity_texts)))

    if not targets:
        raise DetectorError(
            "SOLC_VERSION_UNRESOLVED",
            "no exact solc pin found in Foundry, Hardhat, .solc-version, or Solidity pragma files",
        )

    deduplicated: List[CompilerTarget] = []
    seen = set()
    for item in targets:
        key = (
            item.version,
            str(item.source),
            tuple(sorted((name, str(value)) for name, value in item.settings.items())),
        )
        if key not in seen:
            seen.add(key)
            deduplicated.append(item)
    return deduplicated


def is_configuration_file(path: Path) -> bool:
    return path.name == "foundry.toml" or path.name in HARDHAT_CONFIG_NAMES or path.name in {
        ".solc-version",
        "solc-version",
        "solc.version",
    }


def discover_scoped_targets(
    target: Path, scan_target: Path, files: Sequence[Path]
) -> List[CompilerTarget]:
    """Resolve each source against only the nearest project configuration that governs it."""
    candidates: List[Path] = []
    if scan_target.is_file() and is_configuration_file(scan_target):
        candidates.append(scan_target)
    elif scan_target.is_dir():
        try:
            candidates.extend(
                child
                for child in scan_target.iterdir()
                if child.is_file() and is_configuration_file(child)
            )
        except OSError as exc:
            raise DetectorError(
                "INPUT_UNREADABLE",
                "%s: %s" % (safe_path_label(scan_target, target), os_error_reason(exc)),
            )
    candidates.extend(path for path in files if is_configuration_file(path))
    candidates = sorted(set(candidates))

    solidity_files = [path for path in files if path.suffix.lower() == ".sol"]
    configurations: Dict[Path, List[Path]] = {}
    for path in candidates:
        configurations.setdefault(path.parent.resolve(), []).append(path)

    governed: Dict[Path, List[Path]] = {directory: [] for directory in configurations}
    ungoverned: List[Path] = []
    for source in solidity_files:
        owners = [directory for directory in configurations if is_within(source, directory)]
        if owners:
            owner = max(owners, key=lambda directory: len(directory.parts))
            governed[owner].append(source)
        else:
            ungoverned.append(source)

    targets: List[CompilerTarget] = []
    unresolved: DetectorError | None = None
    for directory, config_files in sorted(configurations.items(), key=lambda item: str(item[0])):
        group_files = [*config_files, *governed[directory]]
        try:
            group_targets = discover_targets(group_files, base=target)
        except DetectorError as exc:
            if exc.code != "SOLC_VERSION_UNRESOLVED":
                raise
            unresolved = exc
            continue
        for compiler in group_targets:
            compiler.files = tuple(sorted(governed[directory]))
        targets.extend(group_targets)

    if ungoverned:
        try:
            group_targets = discover_targets(ungoverned, base=target)
        except DetectorError as exc:
            if exc.code != "SOLC_VERSION_UNRESOLVED":
                raise
            unresolved = exc
        else:
            for compiler in group_targets:
                compiler.files = (compiler.source,) if compiler.source.suffix.lower() == ".sol" else tuple(ungoverned)
            targets.extend(group_targets)

    if not configurations and not ungoverned:
        return discover_targets(files, base=target)
    if not targets:
        if unresolved is not None:
            raise unresolved
        raise DetectorError(
            "SOLC_VERSION_UNRESOLVED",
            "no exact solc pin found in the configuration governing the named files",
        )
    return targets


def evm_condition_matches(actual: Optional[str], expression: str) -> Optional[bool]:
    if actual is None:
        return None
    actual_name = normalize_evm(actual)
    match = re.fullmatch(r"\s*(>=|<=|>|<|==|=)?\s*([A-Za-z0-9_-]+)\s*", expression)
    if not match:
        return None
    comparison = match.group(1) or "=="
    required_name = normalize_evm(match.group(2))
    if actual_name not in EVM_RANK or required_name not in EVM_RANK:
        return None
    left, right = EVM_RANK[actual_name], EVM_RANK[required_name]
    return {
        ">=": left >= right,
        "<=": left <= right,
        ">": left > right,
        "<": left < right,
        "=": left == right,
        "==": left == right,
    }[comparison]


def conditions_match(
    required: Dict[str, Any], settings: Dict[str, Any]
) -> Tuple[bool, List[str]]:
    unknown: List[str] = []
    for key, expected in required.items():
        actual = settings.get(key)
        if key == "evmVersion" and isinstance(expected, str):
            result = evm_condition_matches(actual, expected)
            if result is False:
                return False, []
            if result is None:
                unknown.append(key)
            continue
        if actual is None:
            unknown.append(key)
        elif actual != expected:
            return False, []
    return True, unknown


def severity_is_medium_or_higher(severity: str) -> bool:
    normalized = severity.strip().lower()
    return normalized in {"medium", "medium/high", "high", "critical"}


def version_range_matches(compiler: Version, bug: Dict[str, Any]) -> bool:
    introduced_raw = bug.get("introduced")
    introduced = Version.parse(introduced_raw) if introduced_raw else None
    fixed = Version.parse(str(bug["fixed"]))
    if introduced is not None and compiler < introduced:  # MUTATION_ANCHOR: introduced-bound
        return False
    if fixed is not None and compiler >= fixed:  # MUTATION_ANCHOR: fixed-bound
        return False
    return True


def format_settings(settings: Dict[str, Any]) -> str:
    ordered = ("viaIR", "optimizer", "yulOptimizer", "ABIEncoderV2", "evmVersion")
    parts = []
    for key in ordered:
        value = settings.get(key)
        if value is None:
            rendered = "unknown"
        elif isinstance(value, bool):
            rendered = str(value).lower()
        else:
            rendered = str(value)
        parts.append("%s=%s" % (key, rendered))
    return " ".join(parts)


def inspect_target(
    compiler: CompilerTarget,
    bugs: Sequence[Dict[str, Any]],
    emit_text: bool = True,
    base: Optional[Path] = None,
) -> Tuple[List[Dict[str, Any]], int, int, bool]:
    if emit_text:
        print(
            "COMPILER version=%s source=%s %s"
            % (
                compiler.version,
                safe_path_label(compiler.source, base),
                format_settings(compiler.settings),
            )
        )
        if compiler.version.as_tuple() > CONFIRMED_RELEASE_CEILING:
            print(
                "WARNING COMPILER_VERSION_UNCONFIRMED version=%s exceeds snapshot release ceiling"
                % compiler.version
            )

    findings: List[Dict[str, Any]] = []
    confirmed_count = 0
    unconfirmed_count = 0
    should_gate = False
    for bug in bugs:
        try:
            in_range = version_range_matches(compiler.version, bug)
        except ValueError as exc:
            raise DetectorError("SNAPSHOT_SCHEMA", "%s: %s" % (bug.get("uid"), exc))
        if not in_range:
            continue
        required = bug.get("conditions") or {}
        if not isinstance(required, dict):
            raise DetectorError(
                "SNAPSHOT_SCHEMA", "%s conditions are not an object" % bug.get("uid")
            )
        matched, unknown = conditions_match(required, compiler.settings)  # MUTATION_ANCHOR: conditions
        if not matched:
            continue

        fixed = Version.parse(str(bug["fixed"]))
        is_unconfirmed = fixed.as_tuple() > CONFIRMED_RELEASE_CEILING
        if is_unconfirmed:
            status = "UNCONFIRMED"
            unconfirmed_count += 1
        elif unknown:
            status = "POSSIBLY_AFFECTED"
            confirmed_count += 1
        else:
            status = "AFFECTED"
            confirmed_count += 1

        if status in {"AFFECTED", "POSSIBLY_AFFECTED"}:  # MUTATION_ANCHOR: json-findings-filter
            findings.append(
                {
                    "rule_id": str(bug["uid"]),
                    "name": str(bug["name"]),
                    "link": str(bug["link"]),
                    "severity": str(bug["severity"]),
                    "status": status,
                    "why": (
                        f"The published `{bug['name']}` compiler bug includes Solidity "
                        f"{compiler.version} under the detected settings, so this build can "
                        "produce the incorrect behavior described by that bug."
                    ),
                }
            )

        if emit_text:
            condition_text = json.dumps(required, sort_keys=True, separators=(",", ":"))
            range_start = bug.get("introduced") or "unbounded"
            print(
                "RESULT status=%s uid=%s name=%s link=%s severity=%s range=[%s,%s) conditions=%s unknown=%s"
                % (
                    status,
                    bug["uid"],
                    bug["name"],
                    bug["link"],
                    bug["severity"],
                    range_start,
                    bug["fixed"],
                    condition_text,
                    ",".join(unknown) if unknown else "none",
                )
            )
            if status == "POSSIBLY_AFFECTED":
                print(
                    "MESSAGE version matches and no configuration mismatch was found; confirm unknown settings and the trigger pattern"
                )
            else:
                print("MESSAGE affected by version and config, confirm the trigger pattern")
            handoff = HANDOFFS.get(str(bug["uid"]))
            if handoff:
                print("HANDOFF uid=%s detector=%s" % (bug["uid"], handoff))
        if not is_unconfirmed and severity_is_medium_or_higher(str(bug["severity"])):
            should_gate = True
    return findings, confirmed_count, unconfirmed_count, should_gate


def snapshot_metadata() -> Dict[str, str]:
    return {
        "fetch_date": FETCH_DATE,
        "file": SNAPSHOT_NAME,
        "confirmed_release_ceiling": ".".join(
            str(part) for part in CONFIRMED_RELEASE_CEILING
        ),
    }


def compiler_file_evidence(
    compiler: CompilerTarget, files: Sequence[Path], relative_to: Path
) -> List[Dict[str, str]]:
    solidity_files = list(compiler.files) or [
        path for path in files if path.suffix.lower() == ".sol"
    ]
    applicable = [compiler.source] if compiler.source.suffix.lower() == ".sol" else solidity_files
    evidence: List[Dict[str, str]] = []
    for path in sorted(set(applicable)):
        try:
            displayed = path.resolve().relative_to(relative_to.resolve()).as_posix()
        except (OSError, RuntimeError, ValueError):
            displayed = path.name
        item = {"file": displayed, "version": str(compiler.version)}
        expression = pragma_expression(read_text(path, relative_to))
        if expression:
            item["pragma"] = expression
        evidence.append(item)
    return evidence


def aggregate_findings(findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
    for finding in findings:
        key = tuple(
            str(finding[field])
            for field in ("link", "name", "rule_id", "severity", "status")
        )
        if key not in grouped:
            grouped[key] = {
                field: finding[field]
                for field in ("rule_id", "name", "link", "severity", "status", "why")
            }
            grouped[key]["files"] = []
        known = {
            (item["file"], item["version"], item.get("pragma"))
            for item in grouped[key]["files"]
        }
        for item in finding.get("files", []):
            identity = (item["file"], item["version"], item.get("pragma"))
            if identity not in known:
                grouped[key]["files"].append(item)
                known.add(identity)
    aggregated = list(grouped.values())
    for finding in aggregated:
        finding["files"].sort(key=lambda item: (item["file"], item["version"]))
        versions = sorted({item["version"] for item in finding["files"]})
        finding["why"] = (
            f"The published `{finding['name']}` compiler bug includes Solidity version(s) "
            f"{', '.join(versions)}, so these builds can produce the incorrect behavior "
            "described by that bug."
        )
    return sorted(aggregated, key=lambda item: (item["rule_id"], item["status"]))


def emit_json_report(
    status: str,
    findings: Sequence[Dict[str, Any]],
    errors: Sequence[Dict[str, str]],
) -> None:
    print(
        json.dumps(
            {
                "schema": "openwatch.findings.v1",
                "status": status,
                "findings": list(findings),
                "errors": list(errors),
                "snapshot": snapshot_metadata(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check a repository's pinned solc version against an offline bug snapshot."
    )
    parser.add_argument(
        "target", nargs="?", help="repository directory or relevant project file"
    )
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="exit 1 when a confirmed medium-or-higher finding is reported",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="emit one machine-readable JSON object (the default)",
    )
    parser.add_argument("--human", action="store_true", help="emit the text report")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    human = args.human
    if human:
        emit_header()
    try:
        if not args.target:
            raise DetectorError("INPUT_UNREADABLE", "no target path was provided")
        bugs = load_snapshot()
        try:
            target_path = Path(args.target).resolve()
        except (OSError, RuntimeError) as exc:
            reason = os_error_reason(exc) if isinstance(exc, OSError) else type(exc).__name__
            raise DetectorError(
                "INPUT_UNREADABLE",
                "%s: %s" % (safe_path_label(Path(args.target)), reason),
            )
        files = collect_files(target_path)
        scan_target = resolve_scan_target(target_path)
        compiler_targets = discover_scoped_targets(target_path, scan_target, files)
        if human:
            print(
                "INPUT path=%s files=%d snapshot_entries=%d"
                % (safe_path_label(target_path), len(files), len(bugs))
            )
        findings: List[Dict[str, Any]] = []
        confirmed_total = 0
        unconfirmed_total = 0
        should_gate = False
        for compiler in compiler_targets:
            compiler_findings, confirmed, unconfirmed, compiler_gate = inspect_target(
                compiler, bugs, emit_text=human, base=target_path
            )
            file_evidence = compiler_file_evidence(
                compiler,
                files,
                target_path if target_path.is_dir() else target_path.parent,
            )
            for finding in compiler_findings:
                finding["files"] = file_evidence
            findings.extend(compiler_findings)
            confirmed_total += confirmed
            unconfirmed_total += unconfirmed
            should_gate = should_gate or compiler_gate
        findings = aggregate_findings(findings)
        finding_statuses = {finding["status"] for finding in findings}
        if "AFFECTED" in finding_statuses:
            report_status = "AFFECTED"
        elif "POSSIBLY_AFFECTED" in finding_statuses:
            report_status = "POSSIBLY_AFFECTED"
        elif unconfirmed_total:
            report_status = "UNCONFIRMED"
        else:
            report_status = "CLEAN"
        if human:
            gate_status = "FAIL" if should_gate else "PASS"
            print(
                "SUMMARY confirmed=%d unconfirmed=%d gate=%s"
                % (confirmed_total, unconfirmed_total, gate_status)
            )
        else:
            emit_json_report(report_status, findings, [])
        if args.enforce and should_gate:
            return 1
        return 0
    except DetectorError as exc:
        if human:
            print("ERROR %s: %s" % (exc.code, exc.detail))
            print("SUMMARY confirmed=0 unconfirmed=0 gate=ERROR")
        else:
            emit_json_report(
                "ERROR", [], [{"code": exc.code, "message": exc.detail}]
            )
        return 1 if args.enforce else 0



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
