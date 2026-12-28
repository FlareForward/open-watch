#!/usr/bin/env python3
"""Read-only Solidity detector for non-injective signed-message encodings."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


TOOL = "non-injective-signed-message-encoding-audit"
SCHEMA = "openwatch.findings.v1"

COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.M,
)
FUNCTION_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
ENUM_RE = re.compile(r"\benum\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\{", re.M)
IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
HASH_CALL_RE = re.compile(r"\b(?P<name>keccak256|sha256)\s*\(", re.M)
CONCAT_CALL_RE = re.compile(r"\b(?P<kind>abi\s*\.\s*encodePacked|bytes\s*\.\s*concat)\s*\(", re.M)
ASSEMBLY_RE = re.compile(r"\bassembly\s*\{", re.M)
DECL_RE = re.compile(
    r"\b(?P<type>"
    r"bytes(?:[1-9]|[12][0-9]|3[0-2])?|"
    r"string|address|bool|"
    r"u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?(?:\s*\[\s*\])*|"
    r"[A-Za-z_][A-Za-z0-9_]*(?:\s*\[\s*\])+|"
    r"[A-Za-z_][A-Za-z0-9_]*)"
    r"\s+(?:(?:memory|storage|calldata|payable)\s+)*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b",
    re.M,
)
ASSIGN_RE = re.compile(
    r"(?P<lhs>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<rhs>[^;]+);",
    re.S,
)
DECL_ASSIGN_RE = re.compile(
    r"\b(?P<type>[A-Za-z_][A-Za-z0-9_]*(?:\s*\[\s*\])*|bytes(?:[1-9]|[12][0-9]|3[0-2])?|u?int\d*)"
    r"\s+(?:(?:memory|storage|calldata|payable)\s+)*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<rhs>[^;]+);",
    re.S,
)
RETURN_RE = re.compile(r"\breturn\s+(?P<expr>[^;]+);", re.S)
CALL_NAME_RE = re.compile(
    r"(?P<callee>(?:[A-Za-z_][A-Za-z0-9_]*\s*\.\s*)?[A-Za-z_][A-Za-z0-9_]*)\s*\(",
    re.M,
)
SIGNATURE_NAME_RE = re.compile(r"\b(?:sig|signature|signatures|proof|v|r|s)\b", re.I)
EXCLUDED_DIRS = {
    ".git",
    "node_modules",
    "out",
    "cache",
    "artifacts",
    "broadcast",
    "coverage",
    "lib",
}
RESERVED_NAMES = {
    "abi",
    "address",
    "assembly",
    "bool",
    "bytes",
    "bytes32",
    "calldata",
    "delete",
    "ecrecover",
    "emit",
    "external",
    "false",
    "for",
    "if",
    "internal",
    "keccak256",
    "memory",
    "msg",
    "payable",
    "private",
    "public",
    "pure",
    "require",
    "return",
    "returns",
    "sha256",
    "storage",
    "string",
    "true",
    "uint",
    "uint256",
    "view",
    "while",
}


@dataclass(frozen=True)
class FunctionBlock:
    name: str
    header_start: int
    body_start: int
    end: int
    header: str
    body: str


@dataclass(frozen=True)
class Statement:
    start: int
    end: int
    text: str


@dataclass(frozen=True)
class ConcatSite:
    kind: str
    expr: str
    operands: list[str]
    dynamic_operands: list[str]
    adjacent_dynamic_pairs: list[tuple[str, str]]


@dataclass
class HashSite:
    file: Path
    function: str
    start: int
    body_start: int
    hash_func: str
    hash_expr: str
    concat: ConcatSite
    aliases: set[str] = field(default_factory=set)
    via: str = ""


def blank_preserving_newlines(match: re.Match[str]) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def strip_comments_and_strings(text: str) -> str:
    return COMMENT_OR_STRING_RE.sub(blank_preserving_newlines, text)


def compact(text: str, limit: int = 260) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def find_matching_pair(text: str, open_index: int, open_char: str, close_char: str) -> int:
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == open_char:
            depth += 1
        elif char == close_char:
            depth -= 1
            if depth == 0:
                return index
    return -1


def split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    start = 0
    depth = 0
    for index, char in enumerate(text):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    return [part.strip() for part in parts if part.strip()]


def extract_functions(code: str) -> list[FunctionBlock]:
    functions: list[FunctionBlock] = []
    for match in FUNCTION_RE.finditer(code):
        params_open = code.find("(", match.start())
        params_close = find_matching_pair(code, params_open, "(", ")")
        if params_close == -1:
            continue
        brace = code.find("{", params_close)
        semicolon = code.find(";", params_close)
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue
        end = find_matching_pair(code, brace, "{", "}")
        if end == -1:
            continue
        functions.append(
            FunctionBlock(
                name=match.group("name"),
                header_start=match.start(),
                body_start=brace + 1,
                end=end,
                header=code[match.start() : brace],
                body=code[brace + 1 : end],
            )
        )
    return functions


def enum_names(code: str) -> set[str]:
    return {match.group("name") for match in ENUM_RE.finditer(code)}


def normalize_type(type_text: str) -> str:
    return re.sub(r"\s+", "", type_text.strip())


def is_dynamic_type(type_text: str | None, enums: set[str]) -> bool:
    if not type_text:
        return False
    typ = normalize_type(type_text)
    if typ in enums:
        return False
    if typ in {"bytes", "string"}:
        return True
    return typ.endswith("[]")


def is_fixed_type(type_text: str | None, enums: set[str]) -> bool:
    if not type_text:
        return False
    typ = normalize_type(type_text)
    if typ in enums:
        return True
    if re.fullmatch(r"bytes(?:[1-9]|[12][0-9]|3[0-2])", typ):
        return True
    if typ in {"address", "bool"}:
        return True
    if re.fullmatch(r"u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?", typ):
        return True
    return False


def parse_parameters(header: str) -> dict[str, str]:
    types: dict[str, str] = {}
    open_index = header.find("(")
    close_index = find_matching_pair(header, open_index, "(", ")") if open_index != -1 else -1
    if close_index == -1:
        return types
    for part in split_top_level_commas(header[open_index + 1 : close_index]):
        tokens = [token for token in re.split(r"\s+", part.strip()) if token]
        if len(tokens) < 2:
            continue
        name = tokens[-1]
        if name in RESERVED_NAMES or not IDENT_RE.fullmatch(name):
            continue
        types[name] = tokens[0]
    return types


def extract_declared_types(fn: FunctionBlock) -> dict[str, str]:
    declared = parse_parameters(fn.header)
    for match in DECL_RE.finditer(fn.body):
        name = match.group("name")
        typ = match.group("type")
        if name not in RESERVED_NAMES:
            declared[name] = typ
    return declared


def first_identifier(expr: str) -> str | None:
    for match in IDENT_RE.finditer(expr):
        name = match.group(0)
        if name not in RESERVED_NAMES:
            return name
    return None


def expression_is_fixed_hash(expr: str) -> bool:
    stripped = expr.strip()
    return bool(re.match(r"^(?:keccak256|sha256)\s*\(", stripped))


def expression_is_dynamic_concat(expr: str) -> bool:
    stripped = expr.strip()
    return bool(CONCAT_CALL_RE.match(stripped))


def operand_label(operand: str) -> str:
    ident = first_identifier(operand)
    return ident if ident else compact(operand, 80)


def is_dynamic_operand(operand: str, declared: dict[str, str], enums: set[str]) -> bool:
    stripped = operand.strip()
    if not stripped:
        return False
    if expression_is_fixed_hash(stripped):
        return False
    if expression_is_dynamic_concat(stripped):
        return True
    if re.match(r"^(?:bytes|string)\s*\(", stripped):
        return True
    if re.match(r"^abi\s*\.\s*encode\s*\(", stripped):
        return False
    ident = first_identifier(stripped)
    if not ident:
        return False
    typ = declared.get(ident)
    if is_dynamic_type(typ, enums):
        return True
    if is_fixed_type(typ, enums):
        return False
    return False


def ambiguous_pairs(operands: list[str], declared: dict[str, str], enums: set[str]) -> tuple[list[str], list[tuple[str, str]]]:
    dynamic_flags = [is_dynamic_operand(operand, declared, enums) for operand in operands]
    dynamic_operands = [operand_label(operand) for operand, is_dynamic in zip(operands, dynamic_flags) if is_dynamic]
    pairs: list[tuple[str, str]] = []
    for index in range(len(operands) - 1):
        if dynamic_flags[index] and dynamic_flags[index + 1]:
            pairs.append((operand_label(operands[index]), operand_label(operands[index + 1])))
    return dynamic_operands, pairs


def find_ambiguous_concat(expr: str, declared: dict[str, str], enums: set[str]) -> ConcatSite | None:
    for match in CONCAT_CALL_RE.finditer(expr):
        open_index = match.end() - 1
        close_index = find_matching_pair(expr, open_index, "(", ")")
        if close_index == -1:
            continue
        args = expr[open_index + 1 : close_index]
        operands = split_top_level_commas(args)
        dynamic_operands, pairs = ambiguous_pairs(operands, declared, enums)
        if len(dynamic_operands) >= 2 and pairs:
            kind = re.sub(r"\s+", "", match.group("kind"))
            return ConcatSite(
                kind=kind,
                expr=compact(expr[match.start() : close_index + 1], 420),
                operands=[compact(operand, 120) for operand in operands],
                dynamic_operands=dynamic_operands,
                adjacent_dynamic_pairs=pairs,
            )
    return None


def statement_chunks(body: str) -> list[Statement]:
    statements: list[Statement] = []
    start = 0
    for index, char in enumerate(body):
        if char == ";":
            chunk = body[start : index + 1]
            chunk_start = start
            while chunk and chunk[0] in "{}\n\r\t ":
                chunk = chunk[1:]
                chunk_start += 1
            if chunk.strip():
                statements.append(Statement(chunk_start, index + 1, chunk))
            start = index + 1
    return statements


def contains_name(text: str, name: str) -> bool:
    return re.search(rf"\b{re.escape(name)}\b", text) is not None


def lhs_assignment_name(statement: str, rhs_contains: str | None = None) -> str | None:
    decl = DECL_ASSIGN_RE.search(statement)
    if decl and (rhs_contains is None or rhs_contains in compact(decl.group("rhs"), 10_000)):
        return decl.group("name")
    assignment = ASSIGN_RE.search(statement)
    if not assignment:
        return None
    prefix = statement[: assignment.start("rhs")]
    if prefix.rstrip().endswith(("<", ">", "!", "=")):
        return None
    if rhs_contains is None or rhs_contains in compact(assignment.group("rhs"), 10_000):
        return assignment.group("lhs")
    return None


def add_alias_from_statement(statement: str, site: HashSite) -> None:
    rhs = compact(statement, 10_000)
    references_site = site.hash_expr in rhs or any(contains_name(statement, alias) for alias in site.aliases)
    if not references_site:
        return
    name = lhs_assignment_name(statement)
    if name and name not in RESERVED_NAMES:
        site.aliases.add(name)


def hash_site_referenced(text: str, site: HashSite) -> bool:
    compact_text = compact(text, 20_000)
    if site.hash_expr and site.hash_expr in compact_text:
        return True
    return any(contains_name(text, alias) for alias in site.aliases)


def parse_call_args(text: str, call_match: re.Match[str]) -> tuple[str, str] | None:
    open_index = call_match.end() - 1
    close_index = find_matching_pair(text, open_index, "(", ")")
    if close_index == -1:
        return None
    callee = re.sub(r"\s+", "", call_match.group("callee"))
    return callee, text[open_index + 1 : close_index]


def signature_sink(statement: str, site: HashSite) -> str | None:
    if statement.lstrip().startswith("emit "):
        return None
    if not hash_site_referenced(statement, site):
        return None
    for match in CALL_NAME_RE.finditer(statement):
        parsed = parse_call_args(statement, match)
        if not parsed:
            continue
        callee, args = parsed
        if not hash_site_referenced(args, site):
            continue
        callee_tail = callee.split(".")[-1]
        if callee == "ecrecover":
            return compact(f"{callee}({args})")
        if callee in {"ECDSA.recover", "ECDSA.tryRecover"} or callee_tail in {"recover", "tryRecover"}:
            if SIGNATURE_NAME_RE.search(args):
                return compact(f"{callee}({args})")
        if callee in {
            "SignatureChecker.isValidSignatureNow",
            "SignatureChecker.isValidERC1271SignatureNow",
        } or callee_tail in {"isValidSignatureNow", "isValidERC1271SignatureNow"}:
            if SIGNATURE_NAME_RE.search(args):
                return compact(f"{callee}({args})")
        if callee_tail in {"verify", "_verify"} and SIGNATURE_NAME_RE.search(args):
            return compact(f"{callee}({args})")
    return None


def concat_aliases(fn: FunctionBlock, declared: dict[str, str], enums: set[str]) -> dict[str, ConcatSite]:
    aliases: dict[str, ConcatSite] = {}
    for statement in statement_chunks(fn.body):
        match = DECL_ASSIGN_RE.search(statement.text) or ASSIGN_RE.search(statement.text)
        if not match:
            continue
        rhs = match.group("rhs")
        concat = find_ambiguous_concat(rhs, declared, enums)
        if concat:
            aliases[match.group("name" if "name" in match.groupdict() else "lhs")] = concat
    aliases.update(manual_assembly_concat_aliases(fn.body, declared, enums))
    return aliases


def manual_assembly_concat_aliases(body: str, declared: dict[str, str], enums: set[str]) -> dict[str, ConcatSite]:
    aliases: dict[str, ConcatSite] = {}
    for match in ASSEMBLY_RE.finditer(body):
        open_index = body.find("{", match.start())
        close_index = find_matching_pair(body, open_index, "{", "}") if open_index != -1 else -1
        if close_index == -1:
            continue
        block = body[open_index + 1 : close_index]
        if "mstore" not in block:
            continue
        dynamic_names = sorted(
            {
                name
                for name in IDENT_RE.findall(block)
                if name not in RESERVED_NAMES and is_dynamic_type(declared.get(name), enums)
            }
        )
        if len(dynamic_names) < 2:
            continue
        prior = body[max(0, match.start() - 600) : match.start()]
        target_names = [
            decl.group("name")
            for decl in DECL_RE.finditer(prior)
            if is_dynamic_type(decl.group("type"), enums) and contains_name(block, decl.group("name"))
        ]
        if not target_names:
            continue
        concat = ConcatSite(
            kind="manual-assembly-mstore",
            expr=compact("assembly {" + block + "}", 420),
            operands=dynamic_names,
            dynamic_operands=dynamic_names,
            adjacent_dynamic_pairs=[(dynamic_names[0], dynamic_names[1])],
        )
        for name in target_names:
            aliases[name] = concat
    return aliases


def local_hash_sites(fn: FunctionBlock, file_path: Path, declared: dict[str, str], enums: set[str]) -> list[HashSite]:
    sites: list[HashSite] = []
    aliases = concat_aliases(fn, declared, enums)
    for match in HASH_CALL_RE.finditer(fn.body):
        open_index = match.end() - 1
        close_index = find_matching_pair(fn.body, open_index, "(", ")")
        if close_index == -1:
            continue
        inner = fn.body[open_index + 1 : close_index].strip()
        hash_expr = compact(fn.body[match.start() : close_index + 1], 420)
        concat = find_ambiguous_concat(inner, declared, enums)
        if not concat:
            ident = first_identifier(inner)
            concat = aliases.get(ident) if ident else None
        if not concat:
            continue
        site = HashSite(
            file=file_path,
            function=fn.name,
            start=match.start(),
            body_start=fn.body_start,
            hash_func=match.group("name"),
            hash_expr=hash_expr,
            concat=concat,
        )
        for statement in statement_chunks(fn.body):
            if statement.start <= match.start() < statement.end:
                alias = lhs_assignment_name(statement.text, hash_expr)
                if alias:
                    site.aliases.add(alias)
                break
        sites.append(site)
    return sites


def returned_hash_sites(fn: FunctionBlock, sites: list[HashSite]) -> list[HashSite]:
    returned: list[HashSite] = []
    statements = statement_chunks(fn.body)
    for site in sites:
        for statement in statements:
            if statement.end < site.start:
                continue
            add_alias_from_statement(statement.text, site)
            return_match = RETURN_RE.search(statement.text)
            if return_match and hash_site_referenced(return_match.group("expr"), site):
                returned.append(site)
                break
    return returned


def returned_call_sites(
    fn: FunctionBlock,
    file_path: Path,
    returned_by_function: dict[str, list[HashSite]],
) -> list[HashSite]:
    sites: list[HashSite] = []
    if not returned_by_function:
        return sites
    for statement in statement_chunks(fn.body):
        for helper_name, helper_sites in returned_by_function.items():
            for match in re.finditer(rf"\b{re.escape(helper_name)}\s*\(", statement.text):
                open_index = match.end() - 1
                close_index = find_matching_pair(statement.text, open_index, "(", ")")
                if close_index == -1:
                    continue
                call_expr = compact(statement.text[match.start() : close_index + 1], 220)
                for source_site in helper_sites:
                    site = HashSite(
                        file=file_path,
                        function=fn.name,
                        start=statement.start + match.start(),
                        body_start=fn.body_start,
                        hash_func=source_site.hash_func,
                        hash_expr=call_expr,
                        concat=source_site.concat,
                        via=f"returned by {helper_name}",
                    )
                    alias = lhs_assignment_name(statement.text, call_expr)
                    if alias:
                        site.aliases.add(alias)
                    sites.append(site)
    return sites


def evidence_for(site: HashSite, sink: str) -> str:
    pairs = ", ".join(f"{left}/{right}" for left, right in site.concat.adjacent_dynamic_pairs)
    via = f" ({site.via})" if site.via else ""
    return (
        f"{site.hash_func} over {site.concat.kind}{via}: {site.concat.expr}; "
        f"adjacent dynamic operands: {pairs}; signature sink: {sink}"
    )


def remediation_for(concat: ConcatSite) -> str:
    return (
        "Use abi.encode(...) for signed preimages, or hash each dynamic field separately before packing "
        "with a domain/type separator. If manual concatenation is required, include fixed-width length "
        "prefixes or unambiguous delimiters between every dynamic field before hashing."
    )


def analyze_function_for_sinks(raw: str, fn: FunctionBlock, sites: list[HashSite]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    statements = statement_chunks(fn.body)
    for site in sites:
        for statement in statements:
            if statement.end < site.start:
                continue
            add_alias_from_statement(statement.text, site)
            sink = signature_sink(statement.text, site)
            if not sink:
                continue
            findings.append(
                {
                    "severity": "high",
                    "file": str(site.file),
                    "line": line_for(raw, site.body_start + site.start),
                    "title": "Non-injective signed-message preimage reaches signature verifier",
                    "evidence": evidence_for(site, sink),
                    "remediation": remediation_for(site.concat),
                }
            )
            break
    return findings


def analyze_file(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    code = strip_comments_and_strings(raw)
    functions = extract_functions(code)
    enums = enum_names(code)
    local_by_function: dict[str, list[HashSite]] = {}
    returned_by_function: dict[str, list[HashSite]] = {}
    for fn in functions:
        declared = extract_declared_types(fn)
        sites = local_hash_sites(fn, path, declared, enums)
        local_by_function[fn.name] = sites
        returned = returned_hash_sites(fn, sites)
        if returned:
            returned_by_function[fn.name] = returned

    findings: list[dict[str, Any]] = []
    for fn in functions:
        sites = list(local_by_function.get(fn.name, []))
        sites.extend(returned_call_sites(fn, path, returned_by_function))
        findings.extend(analyze_function_for_sinks(raw, fn, sites))
    return findings


def iter_solidity_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            for child in path.rglob("*.sol"):
                if any(part in EXCLUDED_DIRS for part in child.parts):
                    continue
                files.append(child)
        elif path.is_file() and path.suffix == ".sol":
            files.append(path)
    return sorted(set(files))


def summarize(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"high": 0, "med": 0, "low": 0, "info": 0}
    for finding in findings:
        severity = str(finding.get("severity", "info")).lower()
        if severity in counts:
            counts[severity] += 1
        elif severity == "medium":
            counts["med"] += 1
        else:
            counts["info"] += 1
    return counts


def build_report(paths: list[Path]) -> dict[str, Any]:
    files = iter_solidity_files(paths)
    findings: list[dict[str, Any]] = []
    for file_path in files:
        findings.extend(analyze_file(file_path))
    findings.sort(key=lambda finding: (finding.get("file", ""), finding.get("line", 0), finding.get("title", "")))
    for index, finding in enumerate(findings, start=1):
        finding["id"] = f"NISME-{index:03d}"
    return {
        "schema": SCHEMA,
        "tool": TOOL,
        "status": "error" if not files else ("review" if findings else "pass"),
        "scanned": {"count": len(files), "files": [str(file_path) for file_path in files]},
        "findings": findings,
        "summary": summarize(findings),
        "errors": [] if files else ["no Solidity files found"],
    }


def print_human_summary(report: dict[str, Any]) -> None:
    summary = report["summary"]
    scanned = report["scanned"]["count"]
    print(
        f"{TOOL}: scanned {scanned} Solidity file(s); "
        f"high={summary['high']} med={summary['med']} low={summary['low']} info={summary['info']}",
        file=sys.stderr,
    )
    for finding in report["findings"]:
        print(
            f"- {finding['severity'].upper()} {finding['id']} {finding['file']}:{finding['line']} "
            f"{finding['title']}",
            file=sys.stderr,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Detect non-injective Solidity signed-message preimage encodings."
    )
    parser.add_argument("paths", nargs="+", help="Solidity files or directories to audit")
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="Exit nonzero when at least one high-severity finding is detected",
    )
    args = parser.parse_args(argv)

    paths = [Path(raw).expanduser() for raw in args.paths]
    report = build_report(paths)
    print(json.dumps(report, indent=2, sort_keys=True))
    print_human_summary(report)
    if report["status"] == "error":
        return 2
    return 2 if args.enforce and report["summary"]["high"] > 0 else 0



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
