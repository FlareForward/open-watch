"""Build solc project arguments without reading or executing project code."""

from __future__ import annotations

import re

try:
    import tomllib
except ImportError:  # Python 3.10 has no tomllib; the text fallback below is used instead
    tomllib = None
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SolcProject:
    root: Path
    remappings: tuple[str, ...]

    def arguments(self) -> list[str]:
        arguments = ["--base-path", str(self.root)]
        if self.remappings:
            # Remapping targets are relative to the base path. Adding the same
            # folders as include paths makes solc find one file twice and refuse
            # the import as ambiguous, so remapped projects get the base path only.
            arguments.extend(self.remappings)
            return arguments
        for name in ("lib", "node_modules"):
            include_path = self.root / name
            if include_path.is_dir():
                arguments.extend(("--include-path", str(include_path)))
        return arguments


def _has_project_marker(directory: Path) -> bool:
    if (directory / "remappings.txt").is_file() or (directory / "foundry.toml").is_file():
        return True
    try:
        return any(
            child.is_file() and child.name.startswith("hardhat.config.")
            for child in directory.iterdir()
        )
    except OSError:
        return False


def find_project_root(target: Path) -> Path | None:
    """Return the nearest configured Solidity project containing target."""
    directory = (target if target.is_dir() else target.parent).resolve()
    while True:
        if _has_project_marker(directory):
            return directory
        parent = directory.parent
        if parent == directory:
            return None
        directory = parent


def _remappings_from_text(path: Path) -> list[str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return []
    return [
        line
        for raw_line in lines
        if (line := raw_line.strip()) and not line.startswith("#") and "=" in line
    ]


def _collect_remapping_arrays(value: Any) -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "remappings" and isinstance(item, list):
                found.extend(entry for entry in item if isinstance(entry, str) and "=" in entry)
            else:
                found.extend(_collect_remapping_arrays(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(_collect_remapping_arrays(item))
    return found


def _foundry_remappings(path: Path) -> list[str]:
    if tomllib is not None:
        try:
            with path.open("rb") as handle:
                return _collect_remapping_arrays(tomllib.load(handle))
        except (OSError, ValueError):
            pass
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return []
    match = re.search(r"\bremappings\s*=\s*\[(?P<body>.*?)\]", text, re.DOTALL)
    if not match:
        return []
    return [item for _quote, item in re.findall(r"([\"'])(.*?=.*?)\1", match.group("body"))]


def solc_project(target: Path) -> SolcProject | None:
    root = find_project_root(target)
    if root is None:
        return None
    remappings = _remappings_from_text(root / "remappings.txt")
    remappings.extend(_foundry_remappings(root / "foundry.toml"))
    unique = tuple(dict.fromkeys(item.strip() for item in remappings if item.strip()))
    return SolcProject(root=root, remappings=unique)


def solc_project_arguments(target: Path) -> tuple[list[str], Path | None]:
    project = solc_project(target)
    if project is None:
        return [], None
    return project.arguments(), project.root
