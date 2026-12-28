#!/usr/bin/env python3
"""Detect caller-attested Solidity authorization gates.

The scanner is intentionally lexical: stdlib only, no Solidity compiler, no AST,
no network, and no writes to scanned targets. It strips comments/strings for
structure, extracts contract/function bodies, and reports review prompts for the
caller-attested authorization class.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


TOOL_NAME = "caller-attested-authorization-audit"
SKIP_PARTS = {"lib", "node_modules", "out", "cache"}
SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "ERROR": 4}
IDENT = r"[A-Za-z_][A-Za-z0-9_]*"

CALLER_VALUE = r"(?:msg\.sender|payable\s*\(\s*msg\.sender\s*\)|address\s*\(\s*msg\.sender\s*\))"
CALLER_ATTESTED_RE = re.compile(
    rf"\b{IDENT}(?:\s*\.\s*{IDENT})?\s*"
    rf"\(\s*{CALLER_VALUE}\s*\)\s*\.\s*"
    rf"(?:isModuleEnabled|isOwner|owner|factory|supportsInterface|isRegistered|isVault|asset)\s*\(",
    re.DOTALL,
)
REQUIRE_OR_IF_RE = re.compile(r"\b(require|if)\s*\(")
CONTRACT_RE = re.compile(rf"\b(contract|library)\s+({IDENT})\b[^{{;]*\{{", re.DOTALL)
FUNCTION_RE = re.compile(rf"\b(function\s+({IDENT})|constructor|fallback|receive)\s*\(")
CALL_RE = re.compile(
    rf"(?:(?P<target>{IDENT})|address\s*\(\s*(?P<target_cast>{IDENT})\s*\))"
    rf"\s*\.\s*call\s*(?:\{{[^{{}}]*\}}\s*)?\(\s*(?P<data>{IDENT})\s*\)",
    re.DOTALL,
)
FUNCTION_CALL_RE = re.compile(rf"\b({IDENT})\s*\(")
PRIVILEGE_RE = re.compile(
    r"\bexecTransactionFromModule(?:ReturnData)?\b"
    r"|\.approve\s*\("
    r"|\bonlyOwner\b"
    r"|\bOwnable(?:Upgradeable)?\b"
    r"|\bAccessControl(?:Upgradeable)?\b"
    r"|\bhasRole\s*\("
    r"|\bgrantRole\s*\("
    r"|\brevokeRole\s*\("
    r"|\bDEFAULT_ADMIN_ROLE\b",
    re.DOTALL,
)
ADDRESS_STATE_RE = re.compile(
    rf"\baddress(?:\s+payable)?\s+"
    rf"(?:(?:public|private|internal|external|immutable|constant|override)\s+)*"
    rf"(?P<name>{IDENT})\b"
)


@dataclass
class ParseIssue:
    status: str
    message: str
    position: int


@dataclass
class SourceUnit:
    path: Path
    raw: str
    clean: str
    pairs: Dict[int, int]
    line_starts: List[int]


@dataclass
class ContractScope:
    name: str
    start: int
    body_start: int
    body_end: int
    raw: str
    clean: str
    functions: List["FunctionScope"]


@dataclass
class FunctionScope:
    name: str
    start: int
    body_start: int
    body_end: int
    signature: str
    raw: str
    clean: str
    params: List[str]


@dataclass
class Gate:
    position: int
    condition: str
    snippet: str


@dataclass
class ArbitraryCall:
    position: int
    target: str
    data: str
    snippet: str
    via: str


def make_status(name: str, severity: str, message: str, **extra: object) -> Dict[str, object]:
    item: Dict[str, object] = {"status": name, "severity": severity, "message": message}
    item.update(extra)
    return item


RULE_WHY = {
    "CAA-001 CALLER_ATTESTED_AUTHORIZATION": (
        "This entry point lets the caller attest to its own authorization without an "
        "independent stored or derived identity check."
    ),
    "CAA-002 PRIVILEGED_CONTEXT_ARBITRARY_CALL": (
        "This privileged contract makes an external call whose target and data come from "
        "the caller, so its standing authority can be directed by that caller."
    ),
    "CAA-003 CALLER_ATTESTED_AUTH_WITH_ARBITRARY_CALL": (
        "This entry point combines caller-attested authorization with a caller-controlled "
        "external call, so the weak gate also exposes the contract's standing authority."
    ),
}


def make_finding(rule_id: str, severity: str, path: Path, line: int, snippet: str) -> Dict[str, object]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "file": str(path),
        "line": line,
        "snippet": compact(snippet),
        "why": RULE_WHY[rule_id],
    }


def compact(text: str, limit: int = 240) -> str:
    collapsed = " ".join(text.strip().split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 3] + "..."


def line_starts(text: str) -> List[int]:
    starts = [0]
    for match in re.finditer(r"\n", text):
        starts.append(match.end())
    return starts


def line_number(starts: Sequence[int], position: int) -> int:
    return bisect_right(starts, max(position, 0))


def line_snippet(text: str, starts: Sequence[int], position: int) -> str:
    line = line_number(starts, position)
    start = starts[line - 1]
    end = text.find("\n", start)
    if end == -1:
        end = len(text)
    return text[start:end]


def blank_span(chars: List[str], start: int, end: int) -> None:
    for index in range(start, min(end, len(chars))):
        if chars[index] != "\n":
            chars[index] = " "


def sanitize_source(text: str) -> Tuple[str, List[ParseIssue]]:
    chars = list(text)
    issues: List[ParseIssue] = []
    index = 0
    length = len(text)

    while index < length:
        char = text[index]
        next_char = text[index + 1] if index + 1 < length else ""

        if char == "/" and next_char == "/":
            end = text.find("\n", index + 2)
            if end == -1:
                end = length
            blank_span(chars, index, end)
            index = end
            continue

        if char == "/" and next_char == "*":
            end = text.find("*/", index + 2)
            if end == -1:
                blank_span(chars, index, length)
                issues.append(ParseIssue("UNPARSEABLE", "unterminated block comment", index))
                break
            blank_span(chars, index, end + 2)
            index = end + 2
            continue

        if char in ("'", '"'):
            quote = char
            end = index + 1
            escaped = False
            closed = False
            while end < length:
                current = text[end]
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == quote:
                    closed = True
                    end += 1
                    break
                end += 1
            if not closed:
                blank_span(chars, index, length)
                issues.append(ParseIssue("UNPARSEABLE", "unterminated string literal", index))
                break
            blank_span(chars, index, end)
            index = end
            continue

        index += 1

    return "".join(chars), issues


def delimiter_pairs(clean: str) -> Tuple[Dict[int, int], List[ParseIssue]]:
    open_to_close = {"(": ")", "[": "]", "{": "}"}
    close_to_open = {")": "(", "]": "[", "}": "{"}
    stack: List[Tuple[str, int]] = []
    pairs: Dict[int, int] = {}
    issues: List[ParseIssue] = []

    for index, char in enumerate(clean):
        if char in open_to_close:
            stack.append((char, index))
        elif char in close_to_open:
            if not stack or stack[-1][0] != close_to_open[char]:
                issues.append(ParseIssue("UNPARSEABLE", f"mismatched delimiter {char!r}", index))
                continue
            opener, opener_index = stack.pop()
            pairs[opener_index] = index

    for opener, opener_index in stack:
        issues.append(ParseIssue("UNPARSEABLE", f"unclosed delimiter {opener!r}", opener_index))

    return pairs, issues


def top_level_split(text: str, delimiter: str = ",") -> List[str]:
    parts: List[str] = []
    start = 0
    depth = {"(": 0, "[": 0, "{": 0}
    closer = {")": "(", "]": "[", "}": "{"}
    for index, char in enumerate(text):
        if char in depth:
            depth[char] += 1
        elif char in closer:
            depth[closer[char]] = max(0, depth[closer[char]] - 1)
        elif char == delimiter and not any(depth.values()):
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    return parts


def first_condition_arg(text: str) -> str:
    return top_level_split(text, ",")[0]


def parse_params(signature: str) -> List[str]:
    open_paren = signature.find("(")
    if open_paren == -1:
        return []
    close_paren = -1
    depth = 0
    for index in range(open_paren, len(signature)):
        if signature[index] == "(":
            depth += 1
        elif signature[index] == ")":
            depth -= 1
            if depth == 0:
                close_paren = index
                break
    if close_paren == -1:
        return []
    body = signature[open_paren + 1 : close_paren]
    params: List[str] = []
    keywords = {
        "address",
        "bool",
        "bytes",
        "bytes32",
        "calldata",
        "contract",
        "external",
        "int",
        "memory",
        "payable",
        "storage",
        "string",
        "uint",
    }
    for item in top_level_split(body, ","):
        tokens = re.findall(IDENT, item)
        if len(tokens) < 2:
            continue
        candidate = tokens[-1]
        if candidate not in keywords and not re.fullmatch(r"u?int\d*", candidate):
            params.append(candidate)
    return params


def next_body_start_or_semicolon(clean: str, start: int) -> Tuple[Optional[int], Optional[int]]:
    index = start
    paren = 0
    bracket = 0
    while index < len(clean):
        char = clean[index]
        if char == "(":
            paren += 1
        elif char == ")":
            paren = max(0, paren - 1)
        elif char == "[":
            bracket += 1
        elif char == "]":
            bracket = max(0, bracket - 1)
        elif char == "{" and paren == 0 and bracket == 0:
            return index, None
        elif char == ";" and paren == 0 and bracket == 0:
            return None, index
        index += 1
    return None, None


def extract_functions(unit: SourceUnit, contract: ContractScope) -> List[FunctionScope]:
    functions: List[FunctionScope] = []
    for match in FUNCTION_RE.finditer(unit.clean, contract.body_start + 1, contract.body_end):
        paren_pos = unit.clean.find("(", match.start(), contract.body_end)
        if paren_pos == -1:
            continue
        paren_end = unit.pairs.get(paren_pos)
        if paren_end is None or paren_end > contract.body_end:
            continue
        body_start, semicolon = next_body_start_or_semicolon(unit.clean, paren_end + 1)
        if semicolon is not None or body_start is None or body_start > contract.body_end:
            continue
        body_end = unit.pairs.get(body_start)
        if body_end is None or body_end > contract.body_end:
            continue
        name = match.group(2) if match.group(2) else match.group(1).split()[0]
        signature = unit.clean[match.start() : body_start]
        functions.append(
            FunctionScope(
                name=name,
                start=match.start(),
                body_start=body_start,
                body_end=body_end,
                signature=signature,
                raw=unit.raw[match.start() : body_end + 1],
                clean=unit.clean[match.start() : body_end + 1],
                params=parse_params(signature),
            )
        )
    return functions


def extract_contracts(unit: SourceUnit) -> List[ContractScope]:
    contracts: List[ContractScope] = []
    for match in CONTRACT_RE.finditer(unit.clean):
        body_start = unit.clean.find("{", match.start(), match.end())
        if body_start == -1:
            continue
        body_end = unit.pairs.get(body_start)
        if body_end is None:
            continue
        contract = ContractScope(
            name=match.group(2),
            start=match.start(),
            body_start=body_start,
            body_end=body_end,
            raw=unit.raw[match.start() : body_end + 1],
            clean=unit.clean[match.start() : body_end + 1],
            functions=[],
        )
        contract.functions = extract_functions(unit, contract)
        contracts.append(contract)
    return contracts


def mask_function_bodies(contract: ContractScope) -> str:
    chars = list(contract.clean)
    offset = contract.start
    for function in contract.functions:
        start = max(0, function.start - offset)
        end = min(len(chars), function.body_end + 1 - offset)
        for index in range(start, end):
            if chars[index] != "\n":
                chars[index] = " "
    return "".join(chars)


def state_address_names(contract: ContractScope) -> Set[str]:
    top_level = mask_function_bodies(contract)
    return {match.group("name") for match in ADDRESS_STATE_RE.finditer(top_level)}


def equality_with_name(text: str, name: str) -> bool:
    return bool(
        re.search(rf"\bmsg\.sender\s*(?:==|!=)\s*{re.escape(name)}\b", text)
        or re.search(rf"\b{re.escape(name)}\s*(?:==|!=)\s*msg\.sender\b", text)
    )


def assigned_lookup_names(text: str, lookup_pattern: str) -> Set[str]:
    names: Set[str] = set()
    for match in re.finditer(rf"\b(?:address(?:\s+payable)?\s+)?({IDENT})\s*=\s*[^;]*{lookup_pattern}", text, re.DOTALL):
        names.add(match.group(1))
    return names


def has_independent_binding(contract: ContractScope) -> bool:
    text = contract.clean

    mapping_guard_patterns = [
        rf"\brequire\s*\([^;{{}}]*\b{IDENT}\s*\[\s*msg\.sender\s*\]",
        rf"\bif\s*\([^;{{}}]*\b{IDENT}\s*\[\s*msg\.sender\s*\]",
        rf"!\s*\b{IDENT}\s*\[\s*msg\.sender\s*\]",
        rf"\b{IDENT}\s*\[\s*msg\.sender\s*\]\s*(?:==|!=)",
    ]
    if any(re.search(pattern, text, re.DOTALL) for pattern in mapping_guard_patterns):
        return True

    for name in state_address_names(contract):
        if equality_with_name(text, name):
            return True

    factory_lookup = r"(?:getPool|getPair|getVault|getMarket|pairFor|poolFor)\s*\("
    if re.search(rf"\bmsg\.sender\s*(?:==|!=)\s*[^;]*{factory_lookup}", text, re.DOTALL):
        return True
    if re.search(rf"{factory_lookup}[^;]*(?:==|!=)\s*msg\.sender\b", text, re.DOTALL):
        return True
    for name in assigned_lookup_names(text, factory_lookup):
        if equality_with_name(text, name):
            return True

    create2_lookup = r"(?:Create2\s*\.\s*)?computeAddress\s*\(|CREATE2|create2"
    if re.search(rf"\bmsg\.sender\s*(?:==|!=)\s*[^;]*{create2_lookup}", text, re.DOTALL):
        return True
    if re.search(rf"{create2_lookup}[^;]*(?:==|!=)\s*msg\.sender\b", text, re.DOTALL):
        return True
    for name in assigned_lookup_names(text, create2_lookup):
        if equality_with_name(text, name):
            return True

    return False


def if_body_has_revert(unit: SourceUnit, paren_end: int) -> bool:
    index = paren_end + 1
    while index < len(unit.clean) and unit.clean[index].isspace():
        index += 1
    if index >= len(unit.clean):
        return False
    if unit.clean[index] == "{":
        body_end = unit.pairs.get(index)
        if body_end is None:
            return False
        return bool(re.search(r"\brevert\b", unit.clean[index : body_end + 1]))
    semi = unit.clean.find(";", index)
    if semi == -1:
        semi = min(len(unit.clean), index + 240)
    return bool(re.search(r"\brevert\b", unit.clean[index : semi + 1]))


def gate_conditions(unit: SourceUnit, function: FunctionScope) -> List[Gate]:
    gates: List[Gate] = []
    for match in REQUIRE_OR_IF_RE.finditer(unit.clean, function.body_start, function.body_end):
        keyword = match.group(1)
        paren_pos = match.end() - 1
        paren_end = unit.pairs.get(paren_pos)
        if paren_end is None or paren_end > function.body_end:
            continue
        condition = unit.clean[paren_pos + 1 : paren_end]
        if keyword == "require":
            condition = first_condition_arg(condition)
        elif keyword == "if" and not if_body_has_revert(unit, paren_end):
            continue
        if CALLER_ATTESTED_RE.search(condition):
            gates.append(
                Gate(
                    position=match.start(),
                    condition=condition,
                    snippet=line_snippet(unit.raw, unit.line_starts, match.start()),
                )
            )
    return gates


def direct_arbitrary_calls(unit: SourceUnit, function: FunctionScope) -> List[ArbitraryCall]:
    params = set(function.params)
    calls: List[ArbitraryCall] = []
    for match in CALL_RE.finditer(unit.clean, function.body_start, function.body_end):
        target = match.group("target") or match.group("target_cast") or ""
        data = match.group("data")
        if target in params and data in params:
            calls.append(
                ArbitraryCall(
                    position=match.start(),
                    target=target,
                    data=data,
                    snippet=line_snippet(unit.raw, unit.line_starts, match.start()),
                    via=function.name,
                )
            )
    return calls


def callsite_args(text: str, start: int, pairs: Dict[int, int]) -> Optional[List[str]]:
    paren = text.find("(", start)
    if paren == -1:
        return None
    end = pairs.get(paren)
    if end is None:
        return None
    return [arg.strip() for arg in top_level_split(text[paren + 1 : end], ",")]


def reachable_arbitrary_calls(
    unit: SourceUnit,
    function: FunctionScope,
    functions_by_name: Dict[str, FunctionScope],
    direct_calls_by_function: Dict[str, List[ArbitraryCall]],
) -> List[ArbitraryCall]:
    caller_params = set(function.params)
    reachable: List[ArbitraryCall] = []
    for match in FUNCTION_CALL_RE.finditer(unit.clean, function.body_start, function.body_end):
        callee_name = match.group(1)
        if callee_name not in functions_by_name:
            continue
        callee = functions_by_name[callee_name]
        args = callsite_args(unit.clean, match.start(), unit.pairs)
        if args is None:
            continue
        arg_by_param = {
            param: args[index]
            for index, param in enumerate(callee.params)
            if index < len(args)
        }
        for call in direct_calls_by_function.get(callee.name, []):
            target_arg = arg_by_param.get(call.target, "")
            data_arg = arg_by_param.get(call.data, "")
            if target_arg in caller_params and data_arg in caller_params:
                reachable.append(
                    ArbitraryCall(
                        position=call.position,
                        target=call.target,
                        data=call.data,
                        snippet=call.snippet,
                        via=callee.name,
                    )
                )
    return reachable


def scan_unit(path: Path, raw: str) -> Tuple[List[Dict[str, object]], List[Dict[str, object]]]:
    findings: List[Dict[str, object]] = []
    statuses: List[Dict[str, object]] = []
    clean, sanitize_issues = sanitize_source(raw)
    pairs, pair_issues = delimiter_pairs(clean)
    starts = line_starts(raw)
    unit = SourceUnit(path=path, raw=raw, clean=clean, pairs=pairs, line_starts=starts)

    for issue in sanitize_issues + pair_issues:
        statuses.append(
            make_status(
                issue.status,
                "ERROR",
                issue.message,
                file=str(path),
                line=line_number(starts, issue.position),
            )
        )

    for contract in extract_contracts(unit):
        bound = has_independent_binding(contract)
        privileged = bool(PRIVILEGE_RE.search(contract.clean))
        by_name: Dict[str, FunctionScope] = {function.name: function for function in contract.functions}
        direct_by_name: Dict[str, List[ArbitraryCall]] = {
            function.name: direct_arbitrary_calls(unit, function)
            for function in contract.functions
        }

        for function in contract.functions:
            gates = gate_conditions(unit, function)
            if not gates or bound:
                continue

            direct_calls = direct_by_name.get(function.name, [])
            reachable_calls = reachable_arbitrary_calls(unit, function, by_name, direct_by_name)
            arbitrary_calls = direct_calls + reachable_calls

            for gate in gates:
                findings.append(
                    make_finding(
                        "CAA-001 CALLER_ATTESTED_AUTHORIZATION",
                        "HIGH",
                        path,
                        line_number(starts, gate.position),
                        gate.snippet,
                    )
                )

            if privileged and arbitrary_calls:
                seen_call_positions: Set[Tuple[int, str]] = set()
                for call in arbitrary_calls:
                    key = (call.position, call.via)
                    if key in seen_call_positions:
                        continue
                    seen_call_positions.add(key)
                    findings.append(
                        make_finding(
                            "CAA-002 PRIVILEGED_CONTEXT_ARBITRARY_CALL",
                            "HIGH",
                            path,
                            line_number(starts, call.position),
                            call.snippet,
                        )
                    )

                if direct_calls:
                    findings.append(
                        make_finding(
                            "CAA-003 CALLER_ATTESTED_AUTH_WITH_ARBITRARY_CALL",
                            "HIGH",
                            path,
                            line_number(starts, gates[0].position),
                            gates[0].snippet,
                        )
                    )

    return findings, statuses


def should_skip(path: Path) -> bool:
    return any(part in SKIP_PARTS for part in path.parts)


def collect_solidity_files(inputs: Sequence[str]) -> Tuple[List[Path], List[Dict[str, object]]]:
    statuses: List[Dict[str, object]] = []
    files: List[Path] = []
    if not inputs:
        statuses.append(make_status("NO_INPUT_PATHS", "ERROR", "No input paths were provided."))
        return files, statuses

    for item in inputs:
        path = Path(item).expanduser()
        if not path.exists():
            statuses.append(make_status("PATH_UNREADABLE", "ERROR", "Input path does not exist.", path=str(path)))
            continue
        if not path.is_file() and not path.is_dir():
            statuses.append(make_status("PATH_UNREADABLE", "ERROR", "Input path is not a file or directory.", path=str(path)))
            continue
        if should_skip(path):
            continue
        if path.is_file():
            if path.suffix == ".sol":
                files.append(path)
            continue
        for candidate in path.rglob("*.sol"):
            if not should_skip(candidate):
                files.append(candidate)

    unique: List[Path] = []
    seen: Set[str] = set()
    for path in files:
        key = str(path.resolve()) if path.exists() else str(path)
        if key not in seen:
            seen.add(key)
            unique.append(path)

    if not unique:
        statuses.append(make_status("NO_SOLIDITY_SOURCES", "ERROR", "No Solidity .sol files were found in the input set."))

    return unique, statuses


def build_report(inputs: Sequence[str]) -> Dict[str, object]:
    files, statuses = collect_solidity_files(inputs)
    findings: List[Dict[str, object]] = []

    readable_files = 0
    for path in files:
        try:
            raw = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            statuses.append(
                make_status(
                    "PATH_UNREADABLE",
                    "ERROR",
                    f"Could not read Solidity source: {exc}",
                    path=str(path),
                )
            )
            continue
        readable_files += 1
        unit_findings, unit_statuses = scan_unit(path, raw)
        findings.extend(unit_findings)
        statuses.extend(unit_statuses)

    if readable_files:
        statuses.insert(0, make_status("FILES_SCANNED", "INFO", f"Scanned {readable_files} Solidity file(s).", count=readable_files))

    if findings:
        statuses.append(make_status("FINDINGS_REPORTED", "HIGH", f"Reported {len(findings)} finding(s).", count=len(findings)))
    elif readable_files and not any(status["severity"] == "ERROR" for status in statuses):
        statuses.append(make_status("NO_FINDINGS", "INFO", "No caller-attested authorization findings were detected."))

    high_count = sum(1 for finding in findings if finding["severity"] == "HIGH")
    error_count = sum(1 for status in statuses if status["severity"] == "ERROR")
    return {
        "schema": "openwatch.findings.v1",
        "tool": TOOL_NAME,
        "status": "review" if findings else ("error" if error_count else "pass"),
        "summary": {
            "files_scanned": readable_files,
            "finding_count": len(findings),
            "high_count": high_count,
            "error_count": error_count,
        },
        "statuses": statuses,
        "findings": findings,
    }


def render_human(report: Dict[str, object]) -> str:
    lines = [f"{report['tool']}: {str(report['status']).upper()}"]
    summary = report["summary"]
    lines.append(
        "summary: files_scanned={files_scanned} findings={finding_count} high={high_count} errors={error_count}".format(
            **summary
        )
    )
    for status in report["statuses"]:
        extra = ""
        if "path" in status:
            extra = f" path={status['path']}"
        elif "file" in status:
            extra = f" file={status['file']}:{status.get('line', '?')}"
        lines.append(f"[{status['severity']}] {status['status']}: {status['message']}{extra}")
    findings = report["findings"]
    if findings:
        lines.append("findings:")
        for finding in findings:
            lines.append(
                f"{finding['file']}:{finding['line']}: {finding['severity']} {finding['rule_id']}: {finding['snippet']}"
            )
    else:
        lines.append("findings: none")
    return "\n".join(lines)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Detect caller-attested Solidity authorization gates.")
    parser.add_argument("--human", action="store_true", help="Print readable output instead of JSON.")
    parser.add_argument("--enforce", action="store_true", help="Exit 1 on HIGH findings or ERROR statuses.")
    parser.add_argument("inputs", nargs="*", help="Solidity files or directories to scan.")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    report = build_report(args.inputs)
    if args.human:
        print(render_human(report))
    else:
        print(json.dumps(report, indent=2, sort_keys=True))

    summary = report["summary"]
    if args.enforce and (summary["high_count"] or summary["error_count"]):
        return 1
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
    raise SystemExit(main())
