#!/usr/bin/env python3
"""Scan dependency files and generated scaffold for vulnerable Wizard use."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any


FIXED_VERSION = "0.10.9"
DETECTOR_ID = "oz-wizard-injection-gate"
PACKAGE_JSON_SECTIONS = (
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
    "bundledDependencies",
)
LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock")
SCAFFOLD_EXTENSIONS = {".js", ".cjs", ".mjs", ".ts", ".tsx", ".sol", ".json", ".md"}
SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    "coverage",
    ".next",
    ".turbo",
    ".cache",
    "out",
}
WIZARD_MARKER_RE = re.compile(
    r"openzeppelin\s+contracts\s+wizard|contracts\s+wizard|@openzeppelin/wizard",
    re.I,
)
IDENTIFIER_VALUE_RE = re.compile(
    r'''(?:contract|describe|it|name|symbol|uri|baseURI|baseUri)\s*[:=(]\s*["'`]([^"'`]*)["'`]''',
    re.I,
)
SUSPICIOUS_CHARS = frozenset(";&|`$<>\\\n\r{}()[]")


def normalize_package_name(name: object) -> str:
    return str(name or "").strip().removeprefix("node_modules/")


def is_wizard_package(name: object) -> bool:
    package_name = normalize_package_name(name)
    return (
        package_name == "@openzeppelin/wizard"
        or package_name.startswith("@openzeppelin/wizard-")
        or package_name == "contracts-wizard"
        or package_name.endswith("/contracts-wizard")
    )


def clean_version(raw: object) -> str | None:
    if raw is None:
        return None
    match = re.search(r"(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)", str(raw).strip())
    return match.group(1) if match else None


def version_parts(version: str) -> tuple[int, int, int]:
    core = re.split(r"[+-]", version, maxsplit=1)[0]
    parts = core.split(".")
    return tuple(int(parts[index]) if index < len(parts) and parts[index].isdigit() else 0 for index in range(3))  # type: ignore[return-value]


def is_vulnerable_version(version: str) -> bool:
    cleaned = clean_version(version)
    return bool(cleaned and version_parts(cleaned) < version_parts(FIXED_VERSION))


def read_json(path: Path) -> Any | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None


def make_finding(
    rule: str,
    reason: str,
    localized_step: str,
    evidence: dict[str, Any],
    severity: str = "high",
) -> dict[str, Any]:
    return {
        "detector_id": f"{DETECTOR_ID}.{rule}",
        "severity": severity,
        "reason": reason,
        "localized_step": localized_step,
        "evidence": evidence,
    }


def add_dependency_finding(
    findings: list[dict[str, Any]],
    source: str,
    package_name: object,
    version: object,
    version_source: str,
) -> None:
    cleaned = clean_version(version)
    if not cleaned or not is_wizard_package(package_name) or not is_vulnerable_version(cleaned):
        return
    normalized = normalize_package_name(package_name)
    findings.append(
        make_finding(
            "vulnerable-dependency",
            f"{normalized}@{cleaned} is below the CVE-2026-48054 fixed threshold {FIXED_VERSION}.",
            f"dependency resolution in {source}",
            {
                "cve": "CVE-2026-48054",
                "package": normalized,
                "version": cleaned,
                "fixed_threshold": FIXED_VERSION,
                "source": source,
                "version_source": version_source,
            },
        )
    )


def scan_package_json(repo: Path, findings: list[dict[str, Any]]) -> None:
    package = read_json(repo / "package.json")
    if not isinstance(package, dict):
        return
    for section in PACKAGE_JSON_SECTIONS:
        dependencies = package.get(section)
        if not isinstance(dependencies, dict):
            continue
        for package_name, version_range in dependencies.items():
            add_dependency_finding(
                findings, "package.json", package_name, version_range, section
            )


def scan_package_lock(repo: Path, findings: list[dict[str, Any]]) -> None:
    lock = read_json(repo / "package-lock.json")
    if not isinstance(lock, dict):
        return
    packages = lock.get("packages")
    if isinstance(packages, dict):
        for entry_name, entry in packages.items():
            if isinstance(entry, dict):
                add_dependency_finding(
                    findings,
                    "package-lock.json",
                    normalize_package_name(entry_name),
                    entry.get("version"),
                    "packages",
                )

    def visit(dependencies: object) -> None:
        if not isinstance(dependencies, dict):
            return
        for package_name, entry in dependencies.items():
            if not isinstance(entry, dict):
                continue
            add_dependency_finding(
                findings,
                "package-lock.json",
                package_name,
                entry.get("version"),
                "dependencies",
            )
            visit(entry.get("dependencies"))

    visit(lock.get("dependencies"))


def scan_pnpm_lock(repo: Path, findings: list[dict[str, Any]]) -> None:
    path = repo / "pnpm-lock.yaml"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return
    patterns = (
        re.compile(
            r'''(?:^|\n)\s{2,}(@openzeppelin/wizard(?:-[^:@\s'"]+)?|contracts-wizard):\s*\n(?:\s{4,}.+\n){0,8}?\s{4,}version:\s*['"]?([^'"\s]+)['"]?'''
        ),
        re.compile(
            r'''(?:^|\n)\s{2,}['"]?/?(@openzeppelin/wizard(?:-[^@\s:'"]+)?|contracts-wizard)@([^:'"\s/]+)[^:\n]*:'''
        ),
    )
    for pattern in patterns:
        for match in pattern.finditer(text):
            add_dependency_finding(
                findings, "pnpm-lock.yaml", match.group(1), match.group(2), "lockfile"
            )


def scan_yarn_lock(repo: Path, findings: list[dict[str, Any]]) -> None:
    path = repo / "yarn.lock"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return
    entry_re = re.compile(
        r'''(?:^|\n)([^\n][^:\n]*?(?:@openzeppelin/wizard(?:-[^@\s'",:]+)?|contracts-wizard)[^:\n]*):\n((?:  .+\n?)*)'''
    )
    for match in entry_re.finditer(text):
        package_match = re.search(
            r'''(@openzeppelin/wizard(?:-[^@\s'",:]+)?|contracts-wizard)''',
            match.group(1),
        )
        version_match = re.search(
            r'''^\s{2}version\s+["']?([^"'\s]+)["']?''',
            match.group(2),
            re.M,
        )
        if package_match and version_match:
            add_dependency_finding(
                findings,
                "yarn.lock",
                package_match.group(1),
                version_match.group(1),
                "lockfile",
            )


def scan_generated_scaffold(repo: Path, findings: list[dict[str, Any]]) -> None:
    for root, dirs, filenames in os.walk(repo):
        dirs[:] = sorted(name for name in dirs if name not in SKIP_DIRS)
        for filename in sorted(filenames):
            path = Path(root) / filename
            if path.suffix not in SCAFFOLD_EXTENSIONS:
                continue
            try:
                if path.stat().st_size > 1024 * 1024:
                    continue
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                continue
            if not WIZARD_MARKER_RE.search(text):
                continue
            for match in IDENTIFIER_VALUE_RE.finditer(text):
                value = match.group(1)
                if not any(char in SUSPICIOUS_CHARS for char in value):
                    continue
                relative = path.relative_to(repo).as_posix()
                findings.append(
                    make_finding(
                        "suspicious-generated-scaffold",
                        "Wizard-generated scaffold contains metacharacters in an interpolated identifier-like value.",
                        f"scaffold content in {relative}",
                        {
                            "cve": "CVE-2026-48054",
                            "file": relative,
                            "matched_value": value,
                            "match_offset": match.start(),
                        },
                        severity="medium",
                    )
                )


def scan(repo: Path) -> dict[str, Any]:
    manifests = [repo / "package.json", *(repo / filename for filename in LOCKFILES)]
    has_manifest = any(path.is_file() for path in manifests)
    findings: list[dict[str, Any]] = []
    scan_package_json(repo, findings)
    scan_package_lock(repo, findings)
    scan_pnpm_lock(repo, findings)
    scan_yarn_lock(repo, findings)
    scan_generated_scaffold(repo, findings)
    errors = [] if has_manifest else ["no package manifest found"]
    return {
        "schema": "openwatch.findings.v1",
        "detector_id": DETECTOR_ID,
        "status": "error" if errors else ("fail" if findings else "pass"),
        "fixed_threshold": FIXED_VERSION,
        "findings": findings,
        "errors": errors,
    }


def parse_args(argv: list[str]) -> Path:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path_or_mode", help="repository path, or the legacy word 'scan'")
    parser.add_argument("legacy_path", nargs="?", help="repository path after legacy 'scan'")
    args = parser.parse_args(argv)
    if args.legacy_path is not None:
        if args.path_or_mode != "scan":
            parser.error("two positional arguments require 'scan <repository>'")
        return Path(args.legacy_path).expanduser().resolve()
    return Path(args.path_or_mode).expanduser().resolve()


def main(argv: list[str]) -> int:
    repo = parse_args(argv)
    if not repo.is_dir():
        report = {
            "schema": "openwatch.findings.v1",
            "detector_id": DETECTOR_ID,
            "status": "error",
            "fixed_threshold": FIXED_VERSION,
            "findings": [],
            "errors": [f"repository directory does not exist: {repo}"],
        }
    else:
        report = scan(repo)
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
    raise SystemExit(main(sys.argv[1:]))
