#!/usr/bin/env python3
"""Read-only detector for selected unreleased Solady and OpenZeppelin fixes."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable


NO_FINDINGS = "NO_FINDINGS"
FINDINGS_PRESENT = "FINDINGS_PRESENT"
NO_SOLIDITY_FILES_SCANNED = "NO_SOLIDITY_FILES_SCANNED"
NO_AFFECTED_LIBRARY_FOUND = "NO_AFFECTED_LIBRARY_FOUND"
LIBRARY_VERSION_UNDETERMINED = "LIBRARY_VERSION_UNDETERMINED"
REPO_NOT_FOUND = "REPO_NOT_FOUND"

ERROR_STATUSES = {NO_SOLIDITY_FILES_SCANNED, LIBRARY_VERSION_UNDETERMINED, REPO_NOT_FOUND}
VENDOR_DIRS = {"lib", "node_modules"}
IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "out",
    "cache",
    "artifacts",
    "broadcast",
    "coverage",
    ".next",
    "dist",
    "build",
}


@dataclass(frozen=True)
class CallSite:
    file: str
    line: int
    excerpt: str
    trigger_proven: bool
    reason: str


@dataclass(frozen=True)
class Candidate:
    rule_id: str
    path: Path
    relpath: str
    state: str
    evidence: str


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    source: str
    filenames: tuple[str, ...]
    severity_if_trigger: str
    advisory_only: bool
    classify: Callable[[str], tuple[str, str]]
    is_candidate: Callable[[Path, str], bool]
    call_sites: Callable[[list[tuple[Path, str]]], list[CallSite]]
    no_call_info: str


def norm(text: str) -> str:
    return re.sub(r"\s+", "", text)


def line_number(text: str, index: int) -> int:
    return text.count("\n", 0, max(index, 0)) + 1


def rel(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def is_vendor_path(path: Path) -> bool:
    return bool(VENDOR_DIRS.intersection(path.parts))


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def iter_solidity_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for filename in filenames:
            if filename.endswith(".sol"):
                files.append(Path(dirpath) / filename)
    return sorted(files)


def extract_function(text: str, pattern: str) -> str:
    match = re.search(pattern, text, flags=re.MULTILINE | re.DOTALL)
    if not match:
        return ""
    brace = text.find("{", match.end())
    if brace == -1:
        return ""
    depth = 0
    for i in range(brace, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[match.start() : i + 1]
    return text[match.start() :]


def find_literal_site(root: Path, path: Path, text: str, literals: Iterable[str], trigger: bool, reason: str) -> CallSite:
    best = -1
    for literal in literals:
        idx = text.find(literal)
        if idx != -1 and (best == -1 or idx < best):
            best = idx
    if best == -1:
        best = 0
    start = text.rfind("\n", 0, best) + 1
    end = text.find("\n", best)
    if end == -1:
        end = len(text)
    return CallSite(
        file=rel(root, path),
        line=line_number(text, best),
        excerpt=text[start:end].strip()[:240],
        trigger_proven=trigger,
        reason=reason,
    )


def classify_enumerable(text: str) -> tuple[str, str]:
    seg = extract_function(
        text,
        r"function\s+indexOf\s*\(\s*AddressSet\s+storage\s+\w+\s*,\s*address\s+\w+",
    )
    if not seg:
        return "unknown", "Could not find indexOf(AddressSet storage, address) body."
    n = norm(seg)
    fixed = "value:=shr(96,shl(96,value))" in n
    pre = "ifiszero(value){value:=_ZERO_SENTINEL}" in n and not fixed
    if fixed:
        return "fixed", "indexOf(AddressSet) masks address upper bits with value := shr(96, shl(96, value))."
    if pre:
        return "pre-fix", "indexOf(AddressSet) lacks the address upper-bit cleanup added by 314012ea."
    return "unknown", "indexOf(AddressSet) body did not match the fixed or pre-fix fingerprint."


def classify_tstack(text: str) -> tuple[str, str]:
    top = extract_function(text, r"function\s+top\s*\(\s*TStack\s+storage\s+\w+")
    pop = extract_function(text, r"function\s+pop\s*\(\s*TStack\s+storage\s+\w+")
    if not top or not pop:
        return "unknown", "Could not find both TStack top and pop bodies."
    ntop, npop = norm(top), norm(pop)
    fixed = "ifiszero(shl(128,topPtr))" in ntop and "ifiszero(shl(128,lastTopPtr))" in npop
    pre = "ifiszero(topPtr)" in ntop and "ifiszero(lastTopPtr)" in npop and not fixed
    if fixed:
        return "fixed", "top/pop test TStack length bits with iszero(shl(128, ...))."
    if pre:
        return "pre-fix", "top/pop treat any nonzero base offset as nonempty after clear()."
    return "unknown", "TStack top/pop body did not match the fixed or pre-fix fingerprint."


def classify_libbytes(text: str) -> tuple[str, str]:
    seg = extract_function(
        text,
        r"function\s+uint8At\s*\(\s*BytesStorage\s+storage\s+\$?\w*\s*,\s*uint256\s+\w+",
    )
    if not seg:
        return "unknown", "Could not find uint8At(BytesStorage storage, uint256) body."
    n = norm(seg)
    fixed = (
        "ifiszero(lt(i,and(packed,0xff))){break}" in n
        and "ifiszero(gt(shr(8,packed),i)){break}" in n
    )
    pre = "ifiszero(gt(i,and(0xff,packed)))" in n or "ifiszero(gt(i,shr(8,packed)))" in n
    if fixed:
        return "fixed", "uint8At checks i < length before reading short/spilled bytes."
    if pre:
        return "pre-fix", "uint8At can read padding or stale bytes when i is at/after length."
    return "unknown", "uint8At body did not match the fixed or pre-fix fingerprint."


def classify_lazy_shuffler(text: str) -> tuple[str, str]:
    seg = extract_function(
        text,
        r"function\s+grow\s*\(\s*LazyShuffler\s+storage\s+\$?\w*\s*,\s*uint256\s+\w+",
    )
    if not seg:
        return "unknown", "Could not find grow(LazyShuffler storage, uint256) body."
    n = norm(seg)
    fixed = (
        "letlimit:=or(0xfffe,mul(0xffff0000,gt(o,0xfffe)))" in n
        and "ifor(lt(n,o),gt(n,limit))" in n
    )
    pre = "iflt(n,shr(224,state))" in n and "gt(n,limit)" not in n
    if fixed:
        return "fixed", "grow validates the old-length width boundary and upper bound."
    if pre:
        return "pre-fix", "grow only rejects n < old length and lacks upper/width-bound validation."
    return "unknown", "LazyShuffler.grow body did not match the fixed or pre-fix fingerprint."


def classify_dynamic_array_note(text: str) -> tuple[str, str]:
    n = norm(text)
    has_struct = "structDynamicArray" in n and "uint256[]data;" in n
    if not has_struct:
        return "unknown", "Could not find DynamicArray struct body."
    lower = text.lower()
    fixed = "masquerade as a capacity" in lower and "wrap" in lower and "assigns to `data` too" in lower
    if fixed:
        return "fixed", "DynamicArrayLib contains the 2afba69b calldata/wrap capacity advisory."
    return "pre-fix", "DynamicArrayLib lacks the 2afba69b calldata/wrap capacity advisory note."


def classify_dynamic_buffer_note(text: str) -> tuple[str, str]:
    n = norm(text)
    has_struct = "structDynamicBuffer" in n and "bytesdata;" in n
    if not has_struct:
        return "unknown", "Could not find DynamicBuffer struct body."
    lower = text.lower()
    fixed = "masquerade as a capacity" in lower and "a bytes you did not allocate" in lower
    if fixed:
        return "fixed", "DynamicBufferLib contains the 2afba69b calldata capacity advisory."
    return "pre-fix", "DynamicBufferLib lacks the 2afba69b calldata capacity advisory note."


def classify_oz_arrays(text: str) -> tuple[str, str]:
    seg = extract_function(
        text,
        r"function\s+sort\s*\(\s*address\[\]\s+memory\s+\w+\s*\)\s*internal\s+pure",
    )
    if not seg:
        return "unknown", "Could not find default sort(address[] memory) body."
    nseg, ntext = norm(seg), norm(text)
    fixed = (
        "sort(_castToUint256Array(array),_addressLt);" in nseg
        and "function_addressLt(uint256a,uint256b)" in ntext
        and "returnuint160(a)<uint160(b);" in ntext
    )
    pre = "sort(_castToUint256Array(array),Comparators.lt);" in nseg and not fixed
    if fixed:
        return "fixed", "sort(address[]) uses _addressLt and compares uint160 lower bits."
    if pre:
        return "pre-fix", "sort(address[]) casts to uint256[] and compares dirty full words."
    return "unknown", "Arrays.sort(address[]) body did not match the fixed or pre-fix fingerprint."


def cand_enumerable(path: Path, text: str) -> bool:
    return path.name == "EnumerableSetLib.sol" and "library EnumerableSetLib" in text and "AddressSet" in text


def cand_tstack(path: Path, text: str) -> bool:
    return path.name == "LibTransient.sol" and "library LibTransient" in text and "TStack" in text


def cand_libbytes(path: Path, text: str) -> bool:
    return path.name == "LibBytes.sol" and "library LibBytes" in text and "BytesStorage" in text


def cand_libprng(path: Path, text: str) -> bool:
    return path.name == "LibPRNG.sol" and "library LibPRNG" in text and "LazyShuffler" in text


def cand_dyn_array(path: Path, text: str) -> bool:
    return path.name == "DynamicArrayLib.sol" and ("library DynamicArrayLib" in text or "struct DynamicArray" in text)


def cand_dyn_buffer(path: Path, text: str) -> bool:
    return path.name == "DynamicBufferLib.sol" and ("library DynamicBufferLib" in text or "struct DynamicBuffer" in text)


def cand_oz_arrays(path: Path, text: str) -> bool:
    return path.name == "Arrays.sol" and "library Arrays" in text and "sort(address[] memory array" in text


def call_enum(root: Path, files: list[tuple[Path, str]]) -> list[CallSite]:
    sites: list[CallSite] = []
    for path, text in files:
        if "EnumerableSetLib" not in text or "indexOf(" not in text:
            continue
        if "AddressSet" not in text and ".indexOf(" not in text:
            continue
        trigger = any(p in text for p in ("shl(160", "<< 160", "_dirtyAddress", "dirtyZero", "dirtyThree"))
        reason = (
            "Regression trigger shape is present: dirty address upper bits flow into AddressSet.indexOf."
            if trigger
            else "AddressSet.indexOf is called, but address upper-bit cleanliness is not established statically."
        )
        sites.append(find_literal_site(root, path, text, ("indexOf(",), trigger, reason))
    return sites


def call_tstack(root: Path, files: list[tuple[Path, str]]) -> list[CallSite]:
    sites: list[CallSite] = []
    for path, text in files:
        if "LibTransient" not in text or not any(p in text for p in (".top(", ".pop(", "LibTransient.top(", "LibTransient.pop(")):
            continue
        trigger = ".clear(" in text and any(p in text for p in (".top(", ".pop("))
        reason = (
            "Regression trigger shape is present: TStack is cleared before top/pop."
            if trigger
            else "TStack top/pop is called, but the detector cannot prove no prior clear changed the base offset."
        )
        sites.append(find_literal_site(root, path, text, (".top(", ".pop(", "LibTransient.top(", "LibTransient.pop("), trigger, reason))
    return sites


def call_libbytes(root: Path, files: list[tuple[Path, str]]) -> list[CallSite]:
    sites: list[CallSite] = []
    for path, text in files:
        if "LibBytes" not in text or "uint8At" not in text:
            continue
        compact = norm(text)
        trigger = "setCalldata" in text and any(
            p in compact
            for p in (
                "newbytes(31)",
                "previous[31]=0xbb",
                "abi.encodeWithSelector",
                "uint8At(value,31)",
                "at_(31)",
            )
        )
        reason = (
            "Regression trigger shape is present: calldata/dirty-padding storage is read at or past length."
            if trigger
            else "LibBytes.uint8At is called, but index bounds and storage padding cleanliness are not established statically."
        )
        sites.append(find_literal_site(root, path, text, ("uint8At",), trigger, reason))
    return sites


def call_lazy(root: Path, files: list[tuple[Path, str]]) -> list[CallSite]:
    sites: list[CallSite] = []
    for path, text in files:
        if "LibPRNG" not in text or ".grow(" not in text:
            continue
        compact = norm(text)
        trigger = any(p in compact for p in ("grow(65535", "2**32-1", "type(uint256).max"))
        reason = (
            "Regression trigger shape is present: grow crosses the 65535 width boundary or exceeds 2**32 - 2."
            if trigger
            else "LazyShuffler.grow is called, but target length range is not established statically."
        )
        sites.append(find_literal_site(root, path, text, (".grow(",), trigger, reason))
    return sites


def call_dyn_array(root: Path, files: list[tuple[Path, str]]) -> list[CallSite]:
    sites: list[CallSite] = []
    for path, text in files:
        if "DynamicArrayLib" not in text:
            continue
        compact = norm(text)
        if ".data=" not in compact and ".wrap(" not in compact and "DynamicArrayLib.wrap" not in text:
            continue
        reason = "Advisory trigger shape is present: DynamicArray.data assignment or wrap can import calldata/unallocated memory."
        sites.append(find_literal_site(root, path, text, (".data", ".wrap(", "DynamicArrayLib.wrap"), False, reason))
    return sites


def call_dyn_buffer(root: Path, files: list[tuple[Path, str]]) -> list[CallSite]:
    sites: list[CallSite] = []
    for path, text in files:
        if "DynamicBufferLib" not in text:
            continue
        compact = norm(text)
        if ".data=" not in compact and ".wrap(" not in compact and "DynamicBufferLib.wrap" not in text:
            continue
        reason = "Advisory trigger shape is present: DynamicBuffer.data assignment or wrap can import calldata/unallocated memory."
        sites.append(find_literal_site(root, path, text, (".data", ".wrap(", "DynamicBufferLib.wrap"), False, reason))
    return sites


def call_oz_arrays(root: Path, files: list[tuple[Path, str]]) -> list[CallSite]:
    sites: list[CallSite] = []
    for path, text in files:
        if "Arrays" not in text or "sort(" not in text or "address[]" not in text:
            continue
        trigger = any(p in text for p in ("<< 160", "shl(160", "dirty(", "_dirty(", "upper 96 bits"))
        reason = (
            "Regression trigger shape is present: address[] elements have dirty upper 96 bits before Arrays.sort."
            if trigger
            else "Arrays.sort(address[]) is called, but address upper-bit cleanliness is not established statically."
        )
        sites.append(find_literal_site(root, path, text, ("Arrays.sort", ".sort("), trigger, reason))
    return sites


def rules(root: Path) -> list[Rule]:
    return [
        Rule(
            rule_id="SOLADY_ENUMERABLE_SET_INDEXOF_ADDRESS_DIRTY_BITS",
            title="Solady EnumerableSetLib.indexOf(AddressSet) dirty address upper bits",
            source="Vectorized/solady@314012ea",
            filenames=("EnumerableSetLib.sol",),
            severity_if_trigger="HIGH",
            advisory_only=False,
            classify=classify_enumerable,
            is_candidate=cand_enumerable,
            call_sites=lambda files: call_enum(root, files),
            no_call_info="Library lacks the fix, but no user code outside lib/node_modules calls AddressSet.indexOf.",
        ),
        Rule(
            rule_id="SOLADY_LIBTRANSIENT_TSTACK_CLEAR_TOP_POP",
            title="Solady LibTransient TStack top/pop after clear",
            source="Vectorized/solady@be4758af",
            filenames=("LibTransient.sol",),
            severity_if_trigger="HIGH",
            advisory_only=False,
            classify=classify_tstack,
            is_candidate=cand_tstack,
            call_sites=lambda files: call_tstack(root, files),
            no_call_info="Library lacks the fix, but no user code outside lib/node_modules calls TStack top/pop.",
        ),
        Rule(
            rule_id="SOLADY_LIBBYTES_UINT8AT_STALE_BYTE",
            title="Solady LibBytes.uint8At stale byte after dirty padding or shrink",
            source="Vectorized/solady@9d77aefd",
            filenames=("LibBytes.sol",),
            severity_if_trigger="HIGH",
            advisory_only=False,
            classify=classify_libbytes,
            is_candidate=cand_libbytes,
            call_sites=lambda files: call_libbytes(root, files),
            no_call_info="Library lacks the fix, but no user code outside lib/node_modules calls LibBytes.uint8At.",
        ),
        Rule(
            rule_id="SOLADY_LIBPRNG_LAZY_SHUFFLER_GROW_BOUNDS",
            title="Solady LibPRNG LazyShuffler.grow invalid length validation",
            source="Vectorized/solady@a07082e9",
            filenames=("LibPRNG.sol",),
            severity_if_trigger="HIGH",
            advisory_only=False,
            classify=classify_lazy_shuffler,
            is_candidate=cand_libprng,
            call_sites=lambda files: call_lazy(root, files),
            no_call_info="Library lacks the fix, but no user code outside lib/node_modules calls LazyShuffler.grow.",
        ),
        Rule(
            rule_id="SOLADY_DYNAMIC_ARRAY_DATA_ASSIGNMENT_ADVISORY",
            title="Solady DynamicArrayLib calldata/wrap .data capacity advisory",
            source="Vectorized/solady@2afba69b",
            filenames=("DynamicArrayLib.sol",),
            severity_if_trigger="INFO",
            advisory_only=True,
            classify=classify_dynamic_array_note,
            is_candidate=cand_dyn_array,
            call_sites=lambda files: call_dyn_array(root, files),
            no_call_info="Library lacks the advisory note; no user DynamicArray.data assignment or wrap was detected.",
        ),
        Rule(
            rule_id="SOLADY_DYNAMIC_BUFFER_DATA_ASSIGNMENT_ADVISORY",
            title="Solady DynamicBufferLib calldata .data capacity advisory",
            source="Vectorized/solady@2afba69b",
            filenames=("DynamicBufferLib.sol",),
            severity_if_trigger="INFO",
            advisory_only=True,
            classify=classify_dynamic_buffer_note,
            is_candidate=cand_dyn_buffer,
            call_sites=lambda files: call_dyn_buffer(root, files),
            no_call_info="Library lacks the advisory note; no user DynamicBuffer.data assignment or wrap was detected.",
        ),
        Rule(
            rule_id="OZ_ARRAYS_SORT_ADDRESS_DIRTY_BITS",
            title="OpenZeppelin Arrays.sort(address[]) dirty upper bits ordering",
            source="OpenZeppelin/openzeppelin-contracts@9d0459ea",
            filenames=("Arrays.sol",),
            severity_if_trigger="HIGH",
            advisory_only=False,
            classify=classify_oz_arrays,
            is_candidate=cand_oz_arrays,
            call_sites=lambda files: call_oz_arrays(root, files),
            no_call_info="Library lacks the fix, but no user code outside lib/node_modules calls Arrays.sort(address[]).",
        ),
    ]


def finding(
    severity: str,
    status: str,
    rule: Rule,
    candidate: Candidate,
    message: str,
    call_sites: list[CallSite],
) -> dict:
    return {
        "severity": severity,
        "status": status,
        "rule_id": rule.rule_id,
        "title": rule.title,
        "source": rule.source,
        "library_path": candidate.relpath,
        "library_state": candidate.state,
        "library_evidence": candidate.evidence,
        "message": message,
        "call_sites": [
            {
                "file": site.file,
                "line": site.line,
                "excerpt": site.excerpt,
                "trigger_proven": site.trigger_proven,
                "reason": site.reason,
            }
            for site in call_sites
        ],
    }


def summarize(status: str, findings: list[dict], solidity_count: int, library_count: int) -> dict:
    counts = {"HIGH": 0, "MEDIUM": 0, "INFO": 0, "ERROR": 0}
    for item in findings:
        sev = item["severity"]
        counts[sev] = counts.get(sev, 0) + 1
    if status in ERROR_STATUSES:
        counts["ERROR"] = max(1, counts.get("ERROR", 0))
    if counts["ERROR"]:
        level = "ERROR"
    elif counts["HIGH"]:
        level = "HIGH"
    elif counts["MEDIUM"]:
        level = "MEDIUM"
    elif counts["INFO"] or status == NO_AFFECTED_LIBRARY_FOUND:
        level = "INFO"
    else:
        level = "OK"
    return {
        "status": status,
        "level": level,
        "solidity_files": solidity_count,
        "affected_libraries": library_count,
        "findings": len(findings),
        "high": counts["HIGH"],
        "medium": counts["MEDIUM"],
        "info": counts["INFO"],
        "error": counts["ERROR"],
    }


def text_summary(summary: dict) -> str:
    return (
        "SUMMARY "
        f"status={summary['status']} "
        f"level={summary['level']} "
        f"solidity_files={summary['solidity_files']} "
        f"affected_libraries={summary['affected_libraries']} "
        f"findings={summary['findings']} "
        f"high={summary['high']} "
        f"medium={summary['medium']} "
        f"info={summary['info']} "
        f"error={summary['error']}"
    )


def audit(repo: Path) -> tuple[dict, list[dict], list[dict]]:
    if not repo.exists() or not repo.is_dir():
        summary = summarize(REPO_NOT_FOUND, [], 0, 0)
        return summary, [], []

    sol_files = iter_solidity_files(repo)
    if not sol_files:
        summary = summarize(NO_SOLIDITY_FILES_SCANNED, [], 0, 0)
        return summary, [], []

    file_texts: list[tuple[Path, str]] = []
    for path in sol_files:
        try:
            file_texts.append((path, read_text(path)))
        except OSError:
            continue

    rule_set = rules(repo)
    candidates: list[Candidate] = []
    findings: list[dict] = []
    candidate_paths: set[Path] = set()

    for path, text in file_texts:
        for rule in rule_set:
            if path.name not in rule.filenames:
                continue
            if not rule.is_candidate(path, text):
                continue
            state, evidence = rule.classify(text)
            candidate = Candidate(rule.rule_id, path, rel(repo, path), state, evidence)
            candidates.append(candidate)
            candidate_paths.add(path)

    user_files = [
        (path, text)
        for path, text in file_texts
        if not is_vendor_path(path.relative_to(repo) if path.is_relative_to(repo) else path) and path not in candidate_paths
    ]

    for candidate in candidates:
        rule = next(r for r in rule_set if r.rule_id == candidate.rule_id)
        if candidate.state == "fixed":
            continue
        if candidate.state == "unknown":
            findings.append(
                finding(
                    "ERROR",
                    LIBRARY_VERSION_UNDETERMINED,
                    rule,
                    candidate,
                    "Candidate affected library exists, but its body does not match either fixed or pre-fix fingerprints.",
                    [],
                )
            )
            continue

        sites = rule.call_sites(user_files)
        if not sites:
            findings.append(finding("INFO", FINDINGS_PRESENT, rule, candidate, rule.no_call_info, []))
            continue
        if rule.advisory_only:
            sev = "INFO"
        elif any(site.trigger_proven for site in sites):
            sev = rule.severity_if_trigger
        else:
            sev = "MEDIUM"
        message = (
            "Affected unfixed library copy is called by user code and the regression-test trigger shape is present."
            if sev == "HIGH"
            else "Affected unfixed library copy is called by user code, but trigger input cleanliness could not be fully proven statically."
            if sev == "MEDIUM"
            else "Advisory-only issue or unfixed library copy was observed."
        )
        findings.append(finding(sev, FINDINGS_PRESENT, rule, candidate, message, sites))

    libraries_json = [
        {
            "rule_id": c.rule_id,
            "path": c.relpath,
            "state": c.state,
            "evidence": c.evidence,
        }
        for c in candidates
    ]

    if any(item["severity"] == "ERROR" for item in findings):
        status = LIBRARY_VERSION_UNDETERMINED
    elif findings:
        status = FINDINGS_PRESENT
    elif not candidates:
        status = NO_AFFECTED_LIBRARY_FOUND
    else:
        status = NO_FINDINGS
    summary = summarize(status, findings, len(sol_files), len(candidates))
    return summary, findings, libraries_json


def emit(summary: dict, findings: list[dict], libraries: list[dict], as_human: bool) -> None:
    if not as_human:
        print(
            json.dumps(
                {
                    "schema": "openwatch.findings.v1",
                    "status": summary["status"],
                    "summary": summary,
                    "libraries": libraries,
                    "findings": findings,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        return

    summary_line = text_summary(summary)
    print(summary_line)
    if libraries:
        print("Libraries:")
        for lib in libraries:
            print(f"- {lib['path']} {lib['rule_id']} state={lib['state']} evidence={lib['evidence']}")
    if findings:
        print("Findings:")
        for item in findings:
            print(f"- [{item['severity']}] {item['rule_id']} at {item['library_path']}: {item['message']}")
            for site in item["call_sites"]:
                print(f"  call: {site['file']}:{site['line']} {site['reason']}")
    elif summary["status"] == NO_FINDINGS:
        print("No affected unfixed library copies with call sites were found.")
    elif summary["status"] == NO_AFFECTED_LIBRARY_FOUND:
        print("No affected Solady or OpenZeppelin library copy was visible; this is not a pass for hidden or generated dependencies.")
    print(summary_line)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check vendored Solady/OZ copies for selected unreleased fix fingerprints.")
    parser.add_argument("repo", help="Repository path to scan read-only.")
    parser.add_argument("--json", action="store_true", help="Accepted as a no-op for compatibility.")
    parser.add_argument("--human", action="store_true", help="Emit the text report.")
    parser.add_argument("--enforce", action="store_true", help="Exit 1 on HIGH findings or ERROR statuses.")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    summary, findings, libraries = audit(repo)
    emit(summary, findings, libraries, args.human)
    if args.enforce and (summary["high"] > 0 or summary["error"] > 0 or summary["status"] in ERROR_STATUSES):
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
