#!/usr/bin/env python3
"""Install the optional analysis tools in a repository-local environment."""

from __future__ import annotations

import argparse
import importlib.util
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import Sequence


DEFAULT_COMPILERS = ("0.8.24", "0.8.30", "0.8.34")
PINNED_PACKAGES = {
    "slither": "slither-analyzer==0.11.6",
    "solc": "solc-select==1.2.0",
}
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")


class InstallError(Exception):
    """A failure that can be explained without a traceback."""


class PlainArgumentParser(argparse.ArgumentParser):
    """Turn command-line mistakes into the installer's plain error form."""

    def error(self, message: str) -> None:
        raise InstallError(f"Could not read the installer options because {message}")


def parse_compilers(value: str) -> tuple[str, ...]:
    """Return a checked, ordered list of compiler versions."""
    versions = tuple(part.strip() for part in value.split(",") if part.strip())
    if not versions or any(VERSION_RE.fullmatch(version) is None for version in versions):
        raise InstallError(
            "The compiler list must contain comma-separated versions such as 0.8.24"
        )
    return tuple(dict.fromkeys(versions))


def parser() -> PlainArgumentParser:
    result = PlainArgumentParser(
        description="Install optional Open Watch tools in .tools."
    )
    result.add_argument(
        "--compilers",
        default=",".join(DEFAULT_COMPILERS),
        help="comma-separated Solidity compiler versions",
    )
    result.add_argument("--skip-slither", action="store_true")
    result.add_argument("--skip-solc", action="store_true")
    result.add_argument("--dry-run", action="store_true")
    result.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help=argparse.SUPPRESS,
    )
    return result


def command_text(command: Sequence[object]) -> str:
    return shlex.join(str(part) for part in command)


def run_command(
    command: Sequence[object],
    *,
    environment: dict[str, str] | None = None,
    dry_run: bool = False,
    failure: str,
) -> None:
    """Run one quiet command or print it for a dry run."""
    if dry_run:
        prefix = ""
        if environment and environment.get("VIRTUAL_ENV"):
            prefix = f"VIRTUAL_ENV={shlex.quote(environment['VIRTUAL_ENV'])} "
        print(prefix + command_text(command))
        return
    try:
        completed = subprocess.run(
            [str(part) for part in command],
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        raise InstallError(failure) from error
    if completed.returncode != 0:
        raise InstallError(failure)


def command_succeeds(
    command: Sequence[object], *, environment: dict[str, str] | None = None
) -> bool:
    try:
        completed = subprocess.run(
            [str(part) for part in command],
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except OSError:
        return False
    return completed.returncode == 0


def compiler_path(artifacts: Path, version: str) -> Path:
    return artifacts / f"solc-{version}" / f"solc-{version}"


def write_environment(path: Path, python: Path, artifacts: Path) -> None:
    content = (
        f"export OPENWATCH_SLITHER_PYTHON={shlex.quote(str(python))}\n"
        f"export OPENWATCH_SOLC={shlex.quote(str(artifacts))}\n"
    )
    path.write_text(content, encoding="utf-8")


def print_fetch_notice(*, skip_slither: bool, skip_solc: bool, dry_run: bool) -> None:
    selected: list[str] = []
    if not skip_slither:
        selected.append("slither-analyzer")
    if not skip_solc:
        selected.append("solc-select")
    selection = " and ".join(selected) if selected else "neither project"
    verb = "would fetch" if dry_run else "will fetch"
    print(
        "The optional projects are slither-analyzer and solc-select from the Python "
        f"Package Index, each under its own license chosen by its authors; this run {verb} "
        f"{selection}."
    )


def dry_run_plan(
    root: Path,
    versions: tuple[str, ...],
    *,
    skip_slither: bool,
    skip_solc: bool,
) -> None:
    tools = root / ".tools"
    python = tools / "bin" / "python"
    solc_select = tools / "bin" / "solc-select"
    run_command(
        [sys.executable, "-m", "venv", tools],
        dry_run=True,
        failure="Python could not create the tool environment",
    )
    packages: list[str] = []
    if not skip_slither:
        packages.append(PINNED_PACKAGES["slither"])
    if not skip_solc:
        packages.append(PINNED_PACKAGES["solc"])
    if packages:
        run_command(
            [python, "-m", "pip", "install", *packages],
            dry_run=True,
            failure="The optional tools could not be installed",
        )
    if not skip_solc:
        run_command(
            [solc_select, "install", *versions],
            environment={"VIRTUAL_ENV": str(tools)},
            dry_run=True,
            failure="The requested Solidity compilers could not be installed",
        )
    if not skip_slither:
        run_command(
            [python, "-c", "from slither.slither import Slither"],
            dry_run=True,
            failure="Slither could not be imported after installation",
        )
    print("Would write .tools/env.")


def install(
    root: Path,
    versions: tuple[str, ...],
    *,
    skip_slither: bool,
    skip_solc: bool,
    dry_run: bool,
) -> None:
    root = root.resolve()
    if not root.is_dir():
        raise InstallError("The repository folder does not exist")
    if not sys.executable or not os.access(sys.executable, os.X_OK):
        raise InstallError("Python is not available")
    if importlib.util.find_spec("venv") is None:
        raise InstallError("This Python installation does not include the venv module")

    print_fetch_notice(
        skip_slither=skip_slither,
        skip_solc=skip_solc,
        dry_run=dry_run,
    )

    if dry_run:
        dry_run_plan(
            root,
            versions,
            skip_slither=skip_slither,
            skip_solc=skip_solc,
        )
        return

    tools = root / ".tools"
    python = tools / "bin" / "python"
    solc_select = tools / "bin" / "solc-select"
    artifacts = tools / ".solc-select" / "artifacts"
    if not python.is_file():
        run_command(
            [sys.executable, "-m", "venv", tools],
            failure="Python could not create the tool environment",
        )
    if not python.is_file() or not os.access(python, os.X_OK):
        raise InstallError("Python could not create a usable tool environment")

    packages: list[str] = []
    import_command = [python, "-c", "from slither.slither import Slither"]
    if not skip_slither and not command_succeeds(import_command):
        packages.append(PINNED_PACKAGES["slither"])
    if not skip_solc and not (solc_select.is_file() and os.access(solc_select, os.X_OK)):
        packages.append(PINNED_PACKAGES["solc"])
    if packages:
        run_command(
            [python, "-m", "pip", "install", *packages],
            failure="The optional tools could not be installed, so check the network and try again",
        )

    environment = dict(os.environ)
    environment["VIRTUAL_ENV"] = str(tools)
    if not skip_solc:
        if not (solc_select.is_file() and os.access(solc_select, os.X_OK)):
            raise InstallError("solc-select was installed but could not be run")
        missing = [
            version
            for version in versions
            if not (
                compiler_path(artifacts, version).is_file()
                and os.access(compiler_path(artifacts, version), os.X_OK)
            )
        ]
        if missing:
            run_command(
                [solc_select, "install", *missing],
                environment=environment,
                failure=(
                    "The requested Solidity compilers could not be installed, so check "
                    "the network and version list and try again"
                ),
            )
        for version in versions:
            compiler = compiler_path(artifacts, version)
            if not compiler.is_file() or not os.access(compiler, os.X_OK):
                raise InstallError("A requested Solidity compiler is not executable")

    if not skip_slither:
        run_command(
            import_command,
            failure="Slither was installed but could not be imported",
        )

    write_environment(tools / "env", python.resolve(), artifacts.resolve())
    print("source .tools/env")


def main(argv: Sequence[str] | None = None) -> int:
    try:
        arguments = parser().parse_args(argv)
        versions = parse_compilers(arguments.compilers)
        install(
            arguments.root,
            versions,
            skip_slither=arguments.skip_slither,
            skip_solc=arguments.skip_solc,
            dry_run=arguments.dry_run,
        )
    except InstallError as error:
        print(f"{error}.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Tool installation was stopped.", file=sys.stderr)
        return 1
    except Exception:
        print("Tool installation failed unexpectedly.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
