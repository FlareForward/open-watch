#!/usr/bin/env python3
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


ROOT = os.path.dirname(os.path.abspath(__file__))
PATTERNS_PATH = os.path.join(ROOT, "patterns", "dimensional-mismatch-heuristics.json")
DETECTOR = "dimensional-analysis-unit-mismatch-audit"
REVIEW_KIND = "dimensional-review-needed"


COMMENT_RE = re.compile(r"//.*?$|/\*[\s\S]*?\*/", re.M)
PRICE_WORD = r"(?:price|rate|oracle|index|ratio|exchangeRate|conversionRate|answer)"
AMOUNT_WORD = r"(?:amount|asset|assets|qty|quantity|balance|underlying|principal|collateral)"
SHARE_WORD = r"(?:share|shares|shareAmount|mintedShares)"
PRICE_IDENT = rf"(?=[A-Za-z_][A-Za-z0-9_]*\b)(?=[A-Za-z0-9_]*(?:{PRICE_WORD}))[A-Za-z_][A-Za-z0-9_]*"
AMOUNT_IDENT = rf"(?=[A-Za-z_][A-Za-z0-9_]*\b)(?=[A-Za-z0-9_]*(?:{AMOUNT_WORD}))[A-Za-z_][A-Za-z0-9_]*"
SHARE_IDENT = rf"(?=[A-Za-z_][A-Za-z0-9_]*\b)(?=[A-Za-z0-9_]*(?:{SHARE_WORD}))[A-Za-z_][A-Za-z0-9_]*"
SCALE_RE = re.compile(
    r"(?:/\s*(?:WAD|RAY|SCALE|PRICE_SCALE|ORACLE_SCALE|1e18|1e27|10\s*\*\*\s*\w+|10\s*\*\s*\w+)|"
    r"mulDiv\s*\(|convertToShares\s*\(|convertToAssets\s*\(|previewDeposit\s*\(|previewRedeem\s*\()",
    re.I,
)
PRICE_AMOUNT_RE = re.compile(
    rf"\b(?P<a>{PRICE_IDENT})\b\s*\*\s*\b(?P<b>{AMOUNT_IDENT})\b|"
    rf"\b(?P<c>{AMOUNT_IDENT})\b\s*\*\s*\b(?P<d>{PRICE_IDENT})\b",
    re.I,
)
DIRECT_SHARE_ASSET_RE = re.compile(
    rf"\b(?P<left>(?:{SHARE_IDENT}|{AMOUNT_IDENT}))\b\s*=\s*"
    rf"\b(?P<right>(?:{SHARE_IDENT}|{AMOUNT_IDENT}))\b\s*;",
    re.I,
)
WAD_RAY_RE = re.compile(r"(?:\bWAD\b|1e18|10\s*\*\*\s*18)[\s\S]{0,120}(?:\bRAY\b|1e27|10\s*\*\*\s*27)|(?:\bRAY\b|1e27|10\s*\*\*\s*27)[\s\S]{0,120}(?:\bWAD\b|1e18|10\s*\*\*\s*18)", re.I)
BALANCE_MULT_RE = re.compile(
    r"\b[A-Za-z_][A-Za-z0-9_]*(?:balance|reserve|amount|asset)[A-Za-z0-9_]*\b\s*\*\s*"
    r"\b[A-Za-z_][A-Za-z0-9_]*(?:balance|reserve|amount|asset)[A-Za-z0-9_]*\b",
    re.I,
)
BPS_WAD_RE = re.compile(r"(?:bps|BPS|basis)[\s\S]{0,120}(?:WAD|RAY|1e18|1e27)|(?:WAD|RAY|1e18|1e27)[\s\S]{0,120}(?:bps|BPS|basis)")
DECIMALS_CALL_RE = re.compile(
    r"(?P<prefix>(?:[A-Za-z_][A-Za-z0-9_]*\s*\(\s*[^;{}]*?\s*\)|[A-Za-z_][A-Za-z0-9_]*))\s*\.\s*decimals\s*\(\s*\)"
)
DECIMALS_ASSIGN_RE = re.compile(
    r"(?:^|[^\.\w])(?:uint(?:8|16|32|64|128|256)?|int(?:8|16|32|64|128|256)?|var)?\s*"
    r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
    r"(?P<call>(?:[A-Za-z_][A-Za-z0-9_]*\s*\(\s*[^;{}]*?\s*\)|[A-Za-z_][A-Za-z0-9_]*)\s*\.\s*decimals\s*\(\s*\))"
)
DECIMALS_STATE_RE = re.compile(
    r"\buint(?:8|16|32|64|128|256)?\s+(?:(?:public|private|internal|external)\s+)*"
    r"(?!constant\b)(?!immutable\b)(?P<name>decimals)\b\s*(?:=|;)",
    re.I,
)
FUNCTION_RE = re.compile(r"\bfunction\b[^{;]*\{", re.M)
CONTRACT_RE = re.compile(r"\b(?:contract|library)\s+[A-Za-z_][A-Za-z0-9_]*[^{]*\{", re.M)


def load_patterns():
    with open(PATTERNS_PATH, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    return {item["id"]: item for item in data["patterns"]}


def strip_comments(text):
    return COMMENT_RE.sub("", text)


def solidity_files(target):
    if os.path.isfile(target):
        if target.endswith(".sol"):
            yield target
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "out", "cache", "artifacts", "lib"}]
        for filename in files:
            if filename.endswith(".sol"):
                yield os.path.join(root, filename)


def line_for(text, offset):
    return text.count("\n", 0, offset) + 1


def statement_at(text, offset):
    start = max(text.rfind(";", 0, offset), text.rfind("{", 0, offset), text.rfind("}", 0, offset), text.rfind("\n", 0, offset))
    end_candidates = [pos for pos in (text.find(";", offset), text.find("\n", offset)) if pos != -1]
    end = min(end_candidates) if end_candidates else min(len(text), offset + 240)
    return text[start + 1:end + 1].strip()


def matching_brace(text, open_offset):
    depth = 0
    for index in range(open_offset, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    return -1


def iter_blocks(text, opener_re):
    for match in opener_re.finditer(text):
        open_offset = text.find("{", match.start(), match.end())
        if open_offset == -1:
            continue
        close_offset = matching_brace(text, open_offset)
        if close_offset == -1:
            continue
        yield match.start(), open_offset + 1, close_offset, text[open_offset + 1:close_offset]


def iter_statements(block, base_offset):
    start = 0
    for match in re.finditer(r";", block):
        statement = block[start:match.end()].strip()
        if statement:
            yield base_offset + start, statement
        start = match.end()


def external_decimals_call(call_text):
    match = DECIMALS_CALL_RE.search(call_text)
    if not match:
        return False
    prefix = re.sub(r"\s+", "", match.group("prefix"))
    target = prefix
    cast_match = re.match(r"[A-Za-z_][A-Za-z0-9_]*\((.*)\)$", prefix)
    if cast_match:
        target = cast_match.group(1)
    target = target.strip()
    return target not in {"this", "address(this)"}


def has_scale_arithmetic(statement, scale_name=None):
    if scale_name:
        scale_use = rf"(?:[*/]\s*{re.escape(scale_name)}\b|\b{re.escape(scale_name)}\s*[*/])"
        if not re.search(scale_use, statement):
            return False
        without_scale = re.sub(rf"\b{re.escape(scale_name)}\b", "", statement)
        return bool(re.search(r"[*/]", without_scale))
    if not re.search(r"10\s*\*\*", statement):
        return False
    normalized = re.sub(r"10\s*\*\*\s*[A-Za-z_][A-Za-z0-9_]*", "SCALE", statement)
    return bool(re.search(r"[*/]", normalized))


def scan_runtime_mutable_decimals(path, code, patterns):
    findings = []

    for _, body_start, _, body in iter_blocks(code, FUNCTION_RE):
        decimal_vars = {}
        scale_vars = {}
        statements = list(iter_statements(body, body_start))

        for stmt_offset, statement in statements:
            direct_scale_call = re.search(
                r"10\s*\*\*\s*(?P<call>(?:[A-Za-z_][A-Za-z0-9_]*\s*\(\s*[^;{}]*?\s*\)|[A-Za-z_][A-Za-z0-9_]*)\s*\.\s*decimals\s*\(\s*\))",
                statement,
            )
            if direct_scale_call and external_decimals_call(direct_scale_call.group("call")) and has_scale_arithmetic(statement):
                add(
                    findings,
                    patterns,
                    "DAUM-011-runtime-mutable-external-decimals",
                    path,
                    code,
                    stmt_offset + direct_scale_call.start(),
                    statement,
                )
                continue

            assign = DECIMALS_ASSIGN_RE.search(statement)
            if assign and external_decimals_call(assign.group("call")):
                decimal_vars[assign.group("var")] = stmt_offset + assign.start("var")

            for dec_var, dec_offset in list(decimal_vars.items()):
                scale_assign = re.search(
                    rf"(?:^|[^\.\w])(?P<scale>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*10\s*\*\*\s*{re.escape(dec_var)}\b",
                    statement,
                )
                if scale_assign:
                    scale_vars[scale_assign.group("scale")] = dec_offset
                    continue

                if re.search(rf"10\s*\*\*\s*{re.escape(dec_var)}\b", statement) and has_scale_arithmetic(statement):
                    add(
                        findings,
                        patterns,
                        "DAUM-011-runtime-mutable-external-decimals",
                        path,
                        code,
                        dec_offset,
                        statement,
                    )
                    break

            for scale_var, dec_offset in list(scale_vars.items()):
                if has_scale_arithmetic(statement, scale_var):
                    add(
                        findings,
                        patterns,
                        "DAUM-011-runtime-mutable-external-decimals",
                        path,
                        code,
                        dec_offset,
                        statement,
                    )
                    break

    for _, contract_body_start, _, contract_body in iter_blocks(code, CONTRACT_RE):
        if not DECIMALS_STATE_RE.search(contract_body):
            continue
        setter = re.search(r"\bfunction\b[^{]*\([^)]*\)[^{]*\{[\s\S]{0,500}\bdecimals\s*=", contract_body)
        value_math = re.search(r"10\s*\*\*\s*decimals\b", contract_body) and re.search(
            r"(?:10\s*\*\*\s*decimals\b[\s\S]{0,120}[*/]|[*/][\s\S]{0,120}10\s*\*\*\s*decimals\b)",
            contract_body,
        )
        if setter and value_math:
            add(
                findings,
                patterns,
                "DAUM-011-runtime-mutable-external-decimals",
                path,
                code,
                contract_body_start + setter.start(),
                statement_at(code, contract_body_start + setter.start()),
            )

    return findings


def same_dimension_family(left, right):
    left_lower = left.lower()
    right_lower = right.lower()
    left_share = "share" in left_lower
    right_share = "share" in right_lower
    left_asset = any(word in left_lower for word in ("asset", "amount", "underlying"))
    right_asset = any(word in right_lower for word in ("asset", "amount", "underlying"))
    return (left_share and right_share) or (left_asset and right_asset)


def add(findings, patterns, pattern_id, path, text, offset, evidence):
    pattern = patterns[pattern_id]
    findings.append(
        {
            "id": pattern_id,
            "class": "dimensional-unit-mismatch",
            "kind": REVIEW_KIND,
            "title": pattern["why"].split(";")[0],
            "severity": pattern["severity"],
            "phase": pattern["phase"],
            "why": pattern["why"],
            "file": path,
            "line": line_for(text, offset),
            "evidence": evidence.strip().replace("\n", " ")[:300],
            "detector": DETECTOR,
        }
    )


def scan_file(path, patterns):
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    code = strip_comments(text)
    findings = []

    for match in PRICE_AMOUNT_RE.finditer(code):
        statement = statement_at(code, match.start())
        if SCALE_RE.search(statement):
            continue
        add(findings, patterns, "DAUM-001-price-amount-missing-scale", path, code, match.start(), statement)

    for match in DIRECT_SHARE_ASSET_RE.finditer(code):
        left = match.group("left")
        right = match.group("right")
        statement = statement_at(code, match.start())
        if same_dimension_family(left, right) or SCALE_RE.search(statement):
            continue
        add(findings, patterns, "DAUM-002-direct-share-asset-assignment", path, code, match.start(), statement)

    for match in WAD_RAY_RE.finditer(code):
        add(findings, patterns, "DAUM-003-wad-ray-mixing", path, code, match.start(), statement_at(code, match.start()))

    for match in BALANCE_MULT_RE.finditer(code):
        statement = statement_at(code, match.start())
        if PRICE_AMOUNT_RE.search(statement) or SCALE_RE.search(statement):
            continue
        add(findings, patterns, "DAUM-004-balance-balance-multiply", path, code, match.start(), statement)

    if re.search(r"\bdecimals\s*\(\s*\)", code) and re.search(r"\b(?:WAD|RAY|1e18|1e27)\b", code):
        offset = re.search(r"\bdecimals\s*\(\s*\)", code).start()
        add(findings, patterns, "DAUM-006-decimals-scale-inconsistency", path, code, offset, statement_at(code, offset))

    findings.extend(scan_runtime_mutable_decimals(path, code, patterns))

    for match in BPS_WAD_RE.finditer(code):
        add(findings, patterns, "DAUM-008-bps-wad-rate-mixing", path, code, match.start(), statement_at(code, match.start()))

    return findings


def main():
    parser = argparse.ArgumentParser(description="Read-only prefilter for Solidity dimensional unit mismatch review sites.")
    parser.add_argument("target", help="Solidity file or directory to scan")
    args = parser.parse_args()

    patterns = load_patterns()
    files = list(solidity_files(args.target))
    findings = []
    for path in files:
        findings.extend(scan_file(path, patterns))

    medium_or_higher = sum(1 for finding in findings if finding["severity"] in {"medium", "high", "critical"})
    errors = [] if files else ["no Solidity files found"]
    result = {
        "schema": "openwatch.findings.v1",
        "detector": DETECTOR,
        "target": os.path.abspath(args.target),
        "status": "error" if errors else ("review-needed" if medium_or_higher else "pass"),
        "summary": {
            "files_scanned": len(files),
            "findings": len(findings),
            "medium_or_higher": medium_or_higher,
            "finding_kind": REVIEW_KIND,
        },
        "findings": findings,
        "errors": errors,
    }
    result = display_paths(result, os.path.abspath(args.target), args.target)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 2 if errors else (1 if medium_or_higher else 0)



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
