#!/usr/bin/env python3
import argparse
import json
import os
import re
import sys


DETECTOR = "replay-key-unauthenticated-field-binding-audit"
SCHEMA = "openwatch.findings.v1"
BUG_CLASS = "REPLAY_KEY_NOT_SUBSET_OF_AUTHENTICATED_SET"

REPLAY_NAME_RE = re.compile(
    r"(spent|used|consumed|processed|executed|nullifier|seen|claimed|redeemed)",
    re.IGNORECASE,
)
VERIFY_NAME_RE = re.compile(
    r"(verify|checkProof|validateProof|proveIt|isProven)",
    re.IGNORECASE,
)
ID_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*")
HASH_START_RE = re.compile(r"(keccak256|sha256)\s*\(")
CALL_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*\s*\(")

VERIFY_EXACT = {
    "ecrecover",
    "ECDSA.recover",
    "ECDSA.tryRecover",
    "SignatureChecker.isValidSignatureNow",
    "SignatureChecker.isValidERC1271SignatureNow",
    "MerkleProof.verify",
    "MerkleProof.verifyCalldata",
    "MerkleProof.processProof",
}

KEYWORDS = {
    "abi",
    "address",
    "anonymous",
    "as",
    "assembly",
    "bool",
    "break",
    "bytes",
    "calldata",
    "constant",
    "constructor",
    "continue",
    "contract",
    "delete",
    "do",
    "else",
    "emit",
    "enum",
    "event",
    "external",
    "false",
    "fixed",
    "for",
    "function",
    "hex",
    "if",
    "immutable",
    "import",
    "indexed",
    "interface",
    "internal",
    "is",
    "library",
    "mapping",
    "memory",
    "modifier",
    "new",
    "override",
    "payable",
    "pragma",
    "private",
    "public",
    "pure",
    "return",
    "returns",
    "storage",
    "string",
    "struct",
    "true",
    "type",
    "unicode",
    "using",
    "view",
    "virtual",
    "while",
}

PARAM_QUALIFIERS = {
    "calldata",
    "memory",
    "storage",
    "payable",
    "indexed",
}


def strip_comments_and_strings(src):
    out = list(src)
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n and src[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n - 1:
                if src[i] == "*" and src[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if src[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            out[i] = " "
            i += 1
            while i < n:
                if src[i] == "\\":
                    if src[i] != "\n":
                        out[i] = " "
                    if i + 1 < n and src[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                if src[i] == quote:
                    out[i] = " "
                    i += 1
                    break
                if src[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        i += 1
    return "".join(out)


def find_matching(src, open_idx, open_ch, close_ch):
    depth = 0
    for i in range(open_idx, len(src)):
        if src[i] == open_ch:
            depth += 1
        elif src[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def split_top_level_commas(text):
    parts = []
    start = 0
    paren = bracket = brace = 0
    pairs = {"(": "paren", "[": "bracket", "{": "brace"}
    for i, ch in enumerate(text):
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == "," and paren == 0 and bracket == 0 and brace == 0:
            parts.append(text[start:i].strip())
            start = i + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def normalize_member(token):
    return re.sub(r"\s*\.\s*", ".", token.strip())


def next_nonspace(text, idx):
    while idx < len(text) and text[idx].isspace():
        idx += 1
    return text[idx] if idx < len(text) else ""


def prev_nonspace(text, idx):
    idx -= 1
    while idx >= 0 and text[idx].isspace():
        idx -= 1
    return text[idx] if idx >= 0 else ""


def parse_params(params_text):
    params = {}
    for raw in split_top_level_commas(params_text):
        ids = ID_RE.findall(raw)
        if len(ids) < 2:
            continue
        name = ids[-1]
        if name in PARAM_QUALIFIERS or name in KEYWORDS:
            continue
        location = ""
        for loc in ("calldata", "memory", "storage"):
            if re.search(r"\b" + loc + r"\b", raw):
                location = loc
                break
        params[name] = {"raw": raw, "location": location}
    return params


def iter_top_level_statements(body):
    i = 0
    start = 0
    paren = bracket = 0
    while i < len(body):
        ch = body[i]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{" and paren == 0 and bracket == 0:
            end = find_matching(body, i, "{", "}")
            if end == -1:
                return
            start = end + 1
            i = end + 1
            continue
        elif ch == ";" and paren == 0 and bracket == 0:
            stmt = body[start : i + 1].strip()
            if stmt:
                yield stmt
            start = i + 1
        i += 1


def declaration_lhs(stmt):
    paren = bracket = 0
    for i, ch in enumerate(stmt):
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "=" and paren == 0 and bracket == 0:
            if i + 1 < len(stmt) and stmt[i + 1] == ">":
                continue
            return stmt[:i]
    return stmt


def parse_state_vars(contract_body):
    state = {}
    skip = {
        "event",
        "error",
        "modifier",
        "function",
        "constructor",
        "struct",
        "enum",
        "using",
        "import",
        "pragma",
        "type",
    }
    for stmt in iter_top_level_statements(contract_body):
        words = ID_RE.findall(stmt)
        if not words or words[0] in skip:
            continue
        before_assign = declaration_lhs(stmt).rstrip(" ;")
        ids = ID_RE.findall(before_assign)
        if len(ids) < 2:
            continue
        name = ids[-1]
        if name in KEYWORDS or name in PARAM_QUALIFIERS:
            continue
        state[name] = {
            "constant": bool(re.search(r"\bconstant\b", before_assign)),
            "immutable": bool(re.search(r"\bimmutable\b", before_assign)),
            "raw": stmt,
        }
    return state


def iter_contracts(src):
    for match in re.finditer(r"\b(contract|library|interface)\s+([A-Za-z_][A-Za-z0-9_]*)", src):
        name = match.group(2)
        open_idx = src.find("{", match.end())
        if open_idx == -1:
            continue
        close_idx = find_matching(src, open_idx, "{", "}")
        if close_idx == -1:
            continue
        yield {
            "name": name,
            "body": src[open_idx + 1 : close_idx],
            "body_abs": open_idx + 1,
            "start_abs": match.start(),
            "end_abs": close_idx + 1,
        }


def iter_functions(contract):
    body = contract["body"]
    offset = contract["body_abs"]
    for match in re.finditer(r"\bfunction\b", body):
        pos = match.end()
        while pos < len(body) and body[pos].isspace():
            pos += 1
        name_match = ID_RE.match(body, pos)
        if name_match:
            name = name_match.group(0)
            pos = name_match.end()
        else:
            name = "<fallback>"
        paren_open = body.find("(", pos)
        if paren_open == -1:
            continue
        paren_close = find_matching(body, paren_open, "(", ")")
        if paren_close == -1:
            continue
        semi = body.find(";", paren_close)
        brace_open = body.find("{", paren_close)
        if brace_open == -1 or (semi != -1 and semi < brace_open):
            continue
        brace_close = find_matching(body, brace_open, "{", "}")
        if brace_close == -1:
            continue
        yield {
            "name": name,
            "params": parse_params(body[paren_open + 1 : paren_close]),
            "body": body[brace_open + 1 : brace_close],
            "body_abs": offset + brace_open + 1,
            "start_abs": offset + match.start(),
        }


def statement_end(text, start):
    paren = bracket = brace = 0
    i = start
    while i < len(text):
        ch = text[i]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == ";" and paren == 0 and bracket == 0 and brace == 0:
            return i
        i += 1
    return len(text)


def extract_hash_call(text, start):
    match = HASH_START_RE.match(text[start:])
    if not match:
        return None
    open_idx = start + match.end() - 1
    close_idx = find_matching(text, open_idx, "(", ")")
    if close_idx == -1:
        return None
    return text[start : close_idx + 1].strip()


def collect_local_bindings(body):
    local_hashes = {}
    aliases = {}
    assign_re = re.compile(
        r"(?:\b[A-Za-z_][A-Za-z0-9_<>,\[\]\.\s]*\s+)?\b(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*="
    )
    for match in assign_re.finditer(body):
        eq_idx = body.find("=", match.start("name"))
        if eq_idx == -1:
            continue
        if next_nonspace(body, eq_idx + 1) == "=" or prev_nonspace(body, eq_idx) in "!<>=":
            continue
        name = match.group("name")
        rhs_start = eq_idx + 1
        while rhs_start < len(body) and body[rhs_start].isspace():
            rhs_start += 1
        hash_expr = extract_hash_call(body, rhs_start)
        if hash_expr:
            local_hashes[name] = hash_expr
            continue
        end = statement_end(body, rhs_start)
        rhs = body[rhs_start:end].strip()
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*", rhs):
            aliases[name] = normalize_member(rhs)
    return local_hashes, aliases


def is_allowlisted_operand(operand, state_vars):
    operand = normalize_member(operand)
    root = operand.split(".", 1)[0]
    if operand in {
        "msg.sender",
        "tx.origin",
        "address.this",
        "address(this)",
        "block.chainid",
        "block.number",
        "block.timestamp",
    }:
        return True
    if root in state_vars:
        return True
    return False


def collect_external_operands(expr, params, state_vars, local_hashes, aliases, stack=None):
    if stack is None:
        stack = set()
    found = set()
    for match in TOKEN_RE.finditer(expr):
        token = normalize_member(match.group(0))
        root = token.split(".", 1)[0]
        if token in KEYWORDS or root in KEYWORDS:
            continue
        if next_nonspace(expr, match.end()) == "(":
            continue
        if is_allowlisted_operand(token, state_vars):
            continue
        if token in local_hashes and token not in stack:
            found.update(
                collect_external_operands(
                    local_hashes[token],
                    params,
                    state_vars,
                    local_hashes,
                    aliases,
                    stack | {token},
                )
            )
            continue
        if token in aliases and token not in stack:
            found.update(
                collect_external_operands(
                    aliases[token],
                    params,
                    state_vars,
                    local_hashes,
                    aliases,
                    stack | {token},
                )
            )
            continue
        if root in params:
            found.add(token)
    return found


def iter_calls(body):
    for match in CALL_RE.finditer(body):
        callee = body[match.start() : match.end() - 1].strip()
        open_idx = match.end() - 1
        close_idx = find_matching(body, open_idx, "(", ")")
        if close_idx == -1:
            continue
        yield callee, body[open_idx + 1 : close_idx], match.start(), close_idx + 1


def is_verification_callee(callee):
    normalized = re.sub(r"\s+", "", callee)
    simple = normalized.rsplit(".", 1)[-1]
    if normalized in VERIFY_EXACT or simple in VERIFY_EXACT:
        return True
    return bool(VERIFY_NAME_RE.search(simple))


def collect_authenticated_operands(body, params, state_vars, local_hashes, aliases):
    auth = set()
    calls = []
    for callee, args, start, end in iter_calls(body):
        if not is_verification_callee(callee):
            continue
        ops = collect_external_operands(args, params, state_vars, local_hashes, aliases)
        auth.update(ops)
        calls.append({"callee": re.sub(r"\s+", "", callee), "operands": sorted(ops)})
    return auth, calls


def is_consuming_rhs(rhs):
    rhs = rhs.strip()
    if not rhs:
        return False
    if re.match(r"\btrue\b", rhs):
        return True
    if re.match(r"\bfalse\b", rhs):
        return False
    if re.fullmatch(r"0[xX]0+", rhs) or re.fullmatch(r"0+", rhs):
        return False
    return True


def iter_consumption_writes(body, state_vars):
    for match in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\[", body):
        mapping_name = match.group(1)
        if mapping_name not in state_vars:
            continue
        if not REPLAY_NAME_RE.search(mapping_name):
            continue
        open_idx = match.end() - 1
        close_idx = find_matching(body, open_idx, "[", "]")
        if close_idx == -1:
            continue
        index_expr = body[open_idx + 1 : close_idx].strip()
        pos = close_idx + 1
        while pos < len(body) and body[pos].isspace():
            pos += 1
        if body.startswith("++", pos):
            yield {
                "mapping": mapping_name,
                "index": index_expr,
                "start": match.start(),
                "kind": "increment",
                "rhs": "++",
            }
            continue
        if pos < len(body) and body[pos] == "=" and not body.startswith("==", pos):
            rhs_start = pos + 1
            end = statement_end(body, rhs_start)
            rhs = body[rhs_start:end].strip()
            if is_consuming_rhs(rhs):
                yield {
                    "mapping": mapping_name,
                    "index": index_expr,
                    "start": match.start(),
                    "kind": "assignment",
                    "rhs": rhs,
                }


def resolve_key_hash(index_expr, local_hashes, aliases):
    index_expr = index_expr.strip()
    direct = extract_hash_call(index_expr, 0)
    if direct and direct == index_expr:
        return direct
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", index_expr):
        seen = set()
        current = index_expr
        while current not in seen:
            seen.add(current)
            if current in local_hashes:
                return local_hashes[current]
            alias = aliases.get(current)
            if not alias:
                break
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", alias):
                current = alias
                continue
            direct = extract_hash_call(alias, 0)
            if direct and direct == alias:
                return direct
            break
    return None


def operand_bound(operand, auth_operands):
    if operand in auth_operands:
        return True
    if "." in operand:
        root = operand.split(".", 1)[0]
        if root in auth_operands:
            return True
    return False


def first_top_level_arg(args):
    parts = split_top_level_commas(args)
    return parts[0] if parts else args


def iter_guard_conditions(body):
    for callee, args, start, end in iter_calls(body):
        normalized = re.sub(r"\s+", "", callee)
        if normalized == "require":
            yield first_top_level_arg(args)
    for match in re.finditer(r"\bif\s*\(", body):
        open_idx = body.find("(", match.start())
        if open_idx == -1:
            continue
        close_idx = find_matching(body, open_idx, "(", ")")
        if close_idx == -1:
            continue
        yield body[open_idx + 1 : close_idx]


def operand_in_trusted_state_comparison(operand, body, state_vars):
    if not state_vars:
        return False
    escaped = re.escape(operand).replace(r"\.", r"\s*\.\s*")
    operand_re = re.compile(r"(?<![A-Za-z0-9_\.])" + escaped + r"(?![A-Za-z0-9_])")
    state_res = [
        re.compile(r"(?<![A-Za-z0-9_\.])" + re.escape(name) + r"(?![A-Za-z0-9_])")
        for name in state_vars
    ]
    for condition in iter_guard_conditions(body):
        if not re.search(r"==|!=|<=|>=|<|>", condition):
            continue
        if not operand_re.search(condition):
            continue
        if any(state_re.search(condition) for state_re in state_res):
            return True
    return False


def line_for(src, abs_pos):
    return src.count("\n", 0, abs_pos) + 1


def analyze_function(path, original_src, contract, state_vars, function):
    body = function["body"]
    params = function["params"]
    local_hashes, aliases = collect_local_bindings(body)
    auth_operands, verification_calls = collect_authenticated_operands(
        body, params, state_vars, local_hashes, aliases
    )
    findings = []
    for write in iter_consumption_writes(body, state_vars):
        key_hash = resolve_key_hash(write["index"], local_hashes, aliases)
        if not key_hash:
            continue
        key_operands = collect_external_operands(
            key_hash, params, state_vars, local_hashes, aliases
        )
        if not key_operands:
            continue
        unbound = sorted(op for op in key_operands if not operand_bound(op, auth_operands))
        if not unbound:
            continue
        guarded = [
            op
            for op in unbound
            if operand_in_trusted_state_comparison(op, body, state_vars)
        ]
        severity = "MEDIUM" if len(guarded) == len(unbound) else "HIGH"
        abs_pos = function["body_abs"] + write["start"]
        findings.append(
            {
                "schema": SCHEMA,
                "detector": DETECTOR,
                "class": BUG_CLASS,
                "severity": severity,
                "file": path,
                "line": line_for(original_src, abs_pos),
                "contract": contract["name"],
                "function": function["name"],
                "mapping": write["mapping"],
                "key_expression": " ".join(key_hash.split()),
                "key_operands": sorted(key_operands),
                "authenticated_operands": sorted(auth_operands),
                "unbound_operands": unbound,
                "why": (
                    f"Replay key `{write['mapping']}` includes unauthenticated operand(s) "
                    f"{', '.join(unbound)}, so those values can change while the same authority "
                    "produces a fresh replay key."
                ),
                "trusted_state_comparisons": sorted(guarded),
                "evidence": {
                    "write_kind": write["kind"],
                    "write_rhs": " ".join(write["rhs"].split()),
                    "verification_calls": verification_calls,
                },
            }
        )
    return findings


def analyze_file(path):
    with open(path, "r", encoding="utf-8") as handle:
        original = handle.read()
    stripped = strip_comments_and_strings(original)
    findings = []
    for contract in iter_contracts(stripped):
        state_vars = parse_state_vars(contract["body"])
        for function in iter_functions(contract):
            findings.extend(
                analyze_function(path, original, contract, state_vars, function)
            )
    return findings


def sol_files(target):
    if os.path.isfile(target):
        return [target] if target.endswith(".sol") else []
    files = []
    for root, dirs, names in os.walk(target):
        dirs.sort()
        for name in sorted(names):
            if name.endswith(".sol"):
                files.append(os.path.join(root, name))
    return files


def build_result(target):
    files = sol_files(target)
    findings = []
    errors = []
    for path in files:
        try:
            findings.extend(analyze_file(path))
        except Exception as exc:
            errors.append({"file": path, "error": str(exc)})
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    medium = sum(1 for f in findings if f["severity"] == "MEDIUM")
    if not files:
        errors.append({"file": target, "error": "no Solidity files found"})
    status = "error" if not files else ("partial" if errors else ("review-needed" if findings else "pass"))
    return {
        "schema": SCHEMA,
        "detector": DETECTOR,
        "status": status,
        "target": target,
        "summary": {
            "files_scanned": len(files),
            "findings": len(findings),
            "high": high,
            "medium": medium,
        },
        "findings": findings,
        "errors": errors,
    }


def emit_human(result):
    summary = result["summary"]
    print(
        (
            f"{DETECTOR}: scanned {summary['files_scanned']} file(s), "
            f"{summary['findings']} finding(s): HIGH={summary['high']} "
            f"MEDIUM={summary['medium']}"
        ),
        file=sys.stderr,
    )
    for finding in result["findings"]:
        rel = finding["file"]
        print(
            (
                f"{finding['severity']} {rel}:{finding['line']} "
                f"{finding['contract']}.{finding['function']} "
                f"{finding['mapping']} unbound={','.join(finding['unbound_operands'])}"
            ),
            file=sys.stderr,
        )
    for error in result["errors"]:
        print(f"ERROR {error['file']}: {error['error']}", file=sys.stderr)


def main(argv):
    parser = argparse.ArgumentParser(
        description="Detect replay keys containing unauthenticated calldata or memory operands."
    )
    parser.add_argument("target", help="Solidity file or directory to scan")
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="exit nonzero only when a HIGH finding is present",
    )
    parser.add_argument("--pretty", action="store_true", help="pretty-print JSON")
    args = parser.parse_args(argv)

    result = build_result(args.target)
    emit_human(result)
    if args.pretty:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(json.dumps(result, sort_keys=True))
    if result["status"] == "error":
        return 2
    if args.enforce and result["summary"]["high"] > 0:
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
    sys.exit(main(sys.argv[1:]))
