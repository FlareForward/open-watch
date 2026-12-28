#!/usr/bin/env python3
"""Find accumulator increases that can skip a later checkpoint refresh."""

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
from typing import Any


SCHEMA = "openwatch.findings.v1"
DETECTOR = "reward-accumulator-checkpoint-gated-refresh-audit"
RULE_ID = "RAC-GATED-REFRESH-002"
NOTICE = "structural source reader, not proof"
EXCLUDED_DIRS = {".git", "artifacts", "broadcast", "cache", "node_modules", "out"}

COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.MULTILINE,
)
CONTRACT_RE = re.compile(r"\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)[^;{]*\{")
BLOCK_RE = re.compile(r"\b(function|modifier)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
STATE_RE = re.compile(
    r"\buint(?:8|16|32|64|96|128|160|192|224|256)?\s+"
    r"(?:(?:public|private|internal|external|immutable|constant)\s+)*"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=[^;]+)?;"
)
LOCAL_ASSIGN_RE = re.compile(
    r"\b(?:uint(?:8|16|32|64|96|128|160|192|224|256)?|address|bool)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);"
)
PLUS_ASSIGN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\+=\s*([^;]+);")
ADD_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\1\s*\+\s*([^;]+);"
)
CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;{}()]*)\)")


@dataclass(frozen=True)
class CodeBlock:
    kind: str
    name: str
    header: str
    body: str
    line: int

    @property
    def external_entry(self) -> bool:
        return self.kind == "function" and bool(re.search(r"\b(?:external|public)\b", self.header))


@dataclass(frozen=True)
class Delta:
    balance: str
    checkpoint: str
    raw: str
    kind: str
    expression: str


def clean_source(source: str) -> str:
    def replace(match: re.Match[str]) -> str:
        return "".join("\n" if char == "\n" else " " for char in match.group(0))

    return COMMENT_OR_STRING_RE.sub(replace, source)


def matching_brace(source: str, opening: int) -> int | None:
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return None


def contract_blocks(source: str) -> list[tuple[str, str, int]]:
    found: list[tuple[str, str, int]] = []
    for match in CONTRACT_RE.finditer(source):
        opening = source.find("{", match.start())
        closing = matching_brace(source, opening)
        if closing is not None:
            found.append((match.group(1), source[opening + 1 : closing], opening + 1))
    return found


def top_level_text(body: str) -> str:
    """Keep contract-level declarations while blanking nested bodies."""

    depth = 0
    output: list[str] = []
    for char in body:
        if char == "{":
            depth += 1
            output.append(" ")
        elif char == "}":
            depth = max(0, depth - 1)
            output.append(" ")
        elif depth == 0:
            output.append(char)
        else:
            output.append("\n" if char == "\n" else " ")
    return "".join(output)


def code_blocks(body: str, offset: int, full_source: str) -> list[CodeBlock]:
    blocks: list[CodeBlock] = []
    for match in BLOCK_RE.finditer(body):
        opening = body.find("{", match.end())
        semicolon = body.find(";", match.end())
        if opening < 0 or (semicolon >= 0 and semicolon < opening):
            continue
        closing = matching_brace(body, opening)
        if closing is None:
            continue
        absolute = offset + match.start()
        blocks.append(
            CodeBlock(
                match.group(1),
                match.group(2),
                body[match.start() : opening],
                body[opening + 1 : closing],
                full_source.count("\n", 0, absolute) + 1,
            )
        )
    return blocks


def parameter_names(header: str) -> list[str]:
    opening = header.find("(")
    closing = header.find(")", opening + 1)
    if opening < 0 or closing < opening:
        return []
    names: list[str] = []
    for parameter in header[opening + 1 : closing].split(","):
        words = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", parameter)
        names.append(words[-1] if len(words) > 1 else "")
    return names


def function_signature(block: CodeBlock) -> str:
    opening = block.header.find("(")
    closing = block.header.find(")", opening + 1)
    if opening < 0 or closing < opening:
        return f"{block.name}()"
    types: list[str] = []
    for parameter in block.header[opening + 1 : closing].split(","):
        words = re.findall(r"[A-Za-z_][A-Za-z0-9_]*(?:\[\])?", parameter)
        types.append(words[0] if words else "")
    return f"{block.name}({','.join(item for item in types if item)})"


def helper_returns(blocks: dict[str, CodeBlock]) -> dict[str, tuple[list[str], str]]:
    returns: dict[str, tuple[list[str], str]] = {}
    for name, block in blocks.items():
        match = re.search(r"\breturn\s+([^;]+);", block.body)
        if match:
            returns[name] = (parameter_names(block.header), match.group(1).strip())
    return returns


def substitute_parameters(body: str, block: CodeBlock, arguments: list[str]) -> str:
    result = body
    for name, value in zip(parameter_names(block.header), arguments):
        if name:
            result = re.sub(rf"\b{re.escape(name)}\b", value.strip(), result)
    return result


def expand_calls(text: str, blocks: dict[str, CodeBlock], depth: int = 0) -> str:
    if depth >= 4:
        return text
    changed = False

    def replace(match: re.Match[str]) -> str:
        nonlocal changed
        name = match.group(1)
        block = blocks.get(name)
        if block is None or re.search(r"\breturn\b", block.body):
            return match.group(0)
        arguments = [item.strip() for item in match.group(2).split(",") if item.strip()]
        changed = True
        return "{" + substitute_parameters(block.body, block, arguments) + "}"

    expanded = CALL_RE.sub(replace, text)
    return expand_calls(expanded, blocks, depth + 1) if changed else expanded


def expanded_entry(block: CodeBlock, blocks: dict[str, CodeBlock]) -> str:
    text = expand_calls(block.body, blocks)
    for name, modifier in blocks.items():
        if modifier.kind != "modifier" or not re.search(rf"\b{re.escape(name)}\b", block.header):
            continue
        wrapper = expand_calls(modifier.body, blocks)
        text = re.sub(r"\b_\s*;", "{" + text + "}", wrapper, count=1)
    return text


def aliases_before(text: str, position: int) -> dict[str, str]:
    return {match.group(1): match.group(2).strip() for match in LOCAL_ASSIGN_RE.finditer(text, 0, position)}


def split_arguments(text: str) -> list[str]:
    return [item.strip() for item in text.split(",")]


def resolve_alias(expression: str, aliases: dict[str, str], depth: int = 0) -> str:
    value = expression.strip()
    while value.startswith("(") and value.endswith(")") and matching_brace(
        value.replace("(", "{").replace(")", "}"), 0
    ) == len(value) - 1:
        value = value[1:-1].strip()
    if depth >= 8:
        return value
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value) and value in aliases:
        return resolve_alias(aliases[value], aliases, depth + 1)
    return value


def balance_kind(expression: str, states: set[str], aliases: dict[str, str]) -> tuple[str, str] | None:
    value = resolve_alias(expression, aliases)
    compact = re.sub(r"\s+", "", value)
    if compact == "address(this).balance":
        return "native-balance", value
    if re.search(r"\.balanceOf\(address\(this\)\)", compact):
        return "token-balance", value
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value) and value in states:
        return "state-balance", value
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\(\)", compact):
        return "local-balance-reader", value
    return None


def direct_delta(
    expression: str,
    states: set[str],
    aliases: dict[str, str],
) -> Delta | None:
    minus_re = re.compile(
        r"(?P<left>address\s*\(\s*this\s*\)\s*\.\s*balance|"
        r"[A-Za-z_][A-Za-z0-9_]*\s*\.\s*balanceOf\s*\([^)]*(?:\)[^)]*)?\)|"
        r"[A-Za-z_][A-Za-z0-9_]*(?:\s*\(\s*\))?)\s*-\s*"
        r"(?P<right>[A-Za-z_][A-Za-z0-9_]*)"
    )
    match = minus_re.search(expression)
    if not match:
        return None
    checkpoint = match.group("right")
    if checkpoint not in states:
        return None
    source = balance_kind(match.group("left"), states, aliases)
    if source is None:
        return None
    kind, resolved = source
    return Delta(resolved, checkpoint, match.group(0), kind, expression.strip())


def find_delta(
    expression: str,
    states: set[str],
    aliases: dict[str, str],
    returns: dict[str, tuple[list[str], str]],
    depth: int = 0,
) -> Delta | None:
    if depth >= 8:
        return None
    direct = direct_delta(expression, states, aliases)
    if direct is not None:
        return direct
    value = expression.strip().strip("()")
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value) and value in aliases:
        return find_delta(aliases[value], states, aliases, returns, depth + 1)
    for name in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", expression):
        if name in aliases:
            delta = find_delta(aliases[name], states, aliases, returns, depth + 1)
            if delta is not None:
                return delta
    for match in CALL_RE.finditer(expression):
        helper = returns.get(match.group(1))
        if helper is None:
            continue
        parameters, returned = helper
        arguments = split_arguments(match.group(2))
        substituted = returned
        for name, argument in zip(parameters, arguments):
            if name:
                substituted = re.sub(rf"\b{re.escape(name)}\b", argument, substituted)
        delta = find_delta(substituted, states, aliases, returns, depth + 1)
        if delta is not None:
            return Delta(delta.balance, delta.checkpoint, match.group(0), delta.kind, expression.strip())
    return None


def conditional_ranges(text: str) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for match in re.finditer(r"\b(?:if|else|for|while)\b", text):
        opening = text.find("{", match.end())
        semicolon = text.find(";", match.end())
        if opening >= 0 and (semicolon < 0 or opening < semicolon):
            closing = matching_brace(text, opening)
            if closing is not None:
                ranges.append((opening, closing))
        elif semicolon >= 0:
            ranges.append((match.end(), semicolon))
    return ranges


def assignment_positions(text: str, name: str, start: int) -> list[int]:
    pattern = re.compile(rf"\b{re.escape(name)}\s*(?:\[[^;]+?\]\s*)?=")
    return [match.start() for match in pattern.finditer(text, start)]


def both_branches_write(text: str, name: str, start: int) -> bool:
    tail = text[start:]
    assignment = rf"\b{re.escape(name)}\s*=[^;]+;"
    pattern = re.compile(
        rf"\bif\s*\([^)]*\)\s*(?:\{{[^{{}}]*{assignment}[^{{}}]*\}}|{assignment})\s*"
        rf"else\s*(?:\{{[^{{}}]*{assignment}[^{{}}]*\}}|{assignment})",
        re.DOTALL,
    )
    return pattern.search(tail) is not None


def has_unconditional_refresh(text: str, checkpoint: str, subtraction_position: int) -> bool:
    ranges = conditional_ranges(text)
    for position in assignment_positions(text, checkpoint, subtraction_position + 1):
        between = text[subtraction_position:position]
        conditional_return = re.search(
            r"\bif\s*\([^)]*\)\s*(?:\{[^{}]*\breturn\s*;?[^{}]*\}|\breturn\s*;)",
            between,
            re.DOTALL,
        )
        if not any(low <= position <= high for low, high in ranges) and conditional_return is None:
            return True
    return both_branches_write(text, checkpoint, subtraction_position + 1)


def increase_candidates(text: str, states: set[str]) -> list[tuple[int, str, str]]:
    found: list[tuple[int, str, str]] = []
    for pattern in (PLUS_ASSIGN_RE, ADD_ASSIGN_RE):
        for match in pattern.finditer(text):
            if match.group(1) in states:
                found.append((match.start(), match.group(1), match.group(2)))
    return sorted(found)


def root_findings(
    path: Path,
    source: str,
    contract: str,
    root: CodeBlock,
    blocks: dict[str, CodeBlock],
    states: set[str],
) -> list[dict[str, Any]]:
    text = expanded_entry(root, blocks)
    returns = helper_returns(blocks)
    found: list[dict[str, Any]] = []
    for increase_position, accumulator, expression in increase_candidates(text, states):
        aliases = aliases_before(text, increase_position)
        delta = find_delta(expression, states, aliases, returns)
        if delta is None or delta.checkpoint == accumulator:
            continue
        if not assignment_positions(text, delta.checkpoint, 0):
            continue
        subtraction_position = text.find(delta.raw)
        if subtraction_position < 0 or subtraction_position > increase_position:
            subtraction_position = increase_position
        if has_unconditional_refresh(text, delta.checkpoint, subtraction_position):
            continue
        source_line = next(
            (
                index
                for index, line in enumerate(source.splitlines(), 1)
                if re.search(rf"\b{re.escape(accumulator)}\s*(?:\+=|=)", line)
            ),
            root.line,
        )
        found.append(
            {
                "rule_id": RULE_ID,
                "contract": contract,
                "F": function_signature(root),
                "function": function_signature(root),
                "increment_function": root.name,
                "file": str(path),
                "line": source_line,
                "A": accumulator,
                "L": delta.checkpoint,
                "balance_source": {"kind": delta.kind, "expression": delta.balance},
                "subtraction": {"function": root.name, "line": source_line},
                "path_skipping_L_write": [
                    {"function": root.name, "line": source_line, "kind": "SUBTRACTION"},
                    {"function": root.name, "line": source_line, "kind": "NORMAL_EXIT"},
                ],
                "reason": (
                    "a reachable accumulator increase uses a live-balance-minus-checkpoint value, "
                    "and at least one source path can exit without a checkpoint write after the subtraction"
                ),
                "notice": NOTICE,
            }
        )
    return found


def scan_file(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    source = path.read_text(encoding="utf-8", errors="replace")
    clean = clean_source(source)
    contracts = contract_blocks(clean)
    if re.search(r"\bcontract\s+[A-Za-z_]", clean) and not contracts:
        return [], [f"{path}: unbalanced contract braces"]
    findings: list[dict[str, Any]] = []
    for contract, body, offset in contracts:
        blocks_list = code_blocks(body, offset, source)
        blocks = {block.name: block for block in blocks_list}
        states = set(STATE_RE.findall(top_level_text(body)))
        for root in blocks_list:
            if root.external_entry:
                findings.extend(root_findings(path, source, contract, root, blocks, states))
    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in findings:
        key = (str(item["contract"]), str(item["F"]), str(item["A"]))
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique, []


def solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".sol" else []
    return sorted(
        path
        for path in target.rglob("*.sol")
        if path.is_file() and not any(part in EXCLUDED_DIRS for part in path.parts)
    )


def analyze(target: Path) -> dict[str, Any]:
    files = solidity_files(target)
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    if not files:
        errors.append("no Solidity files found")
    for path in files:
        try:
            file_findings, file_errors = scan_file(path)
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        findings.extend(file_findings)
        errors.extend(file_errors)
    status = "review-needed" if findings else ("UNMEASURED" if errors else "no-structural-match")
    return {
        "schema": SCHEMA,
        "detector": DETECTOR,
        "rule_id": RULE_ID,
        "analysis_kind": "standard-library-structural-source-reader",
        "status": status,
        "target": str(target),
        "notice": NOTICE,
        "summary": {"files_scanned": len(files), "findings": len(findings)},
        "findings": findings,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Solidity file or directory to scan")
    args = parser.parse_args(argv)
    target = Path(args.target).expanduser().resolve()
    if not target.exists():
        result = {
            "schema": SCHEMA,
            "detector": DETECTOR,
            "rule_id": RULE_ID,
            "analysis_kind": "standard-library-structural-source-reader",
            "status": "UNMEASURED",
            "target": str(target),
            "notice": NOTICE,
            "summary": {"files_scanned": 0, "findings": 0},
            "findings": [],
            "errors": [f"target does not exist: {target}"],
        }
        print(json.dumps(display_paths(result, target, args.target), indent=2, sort_keys=True))
        return 2
    result = analyze(target)
    result = display_paths(result, target, args.target)
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["errors"]:
        return 2
    return 1 if result["findings"] else 0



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
