#!/usr/bin/env python3
import argparse
import json
import os
import re
import subprocess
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
from collections import Counter


TOOL = "envor-silent-fallback-audit"
VERSION = "0.1.0"
SKIP_DIRS = {"lib", "node_modules", "out", "cache", "broadcast", ".git", "tmp"}

PRE_STATUS = "PRE_1_8_5_MALFORMED_FALLS_BACK"
POST_STATUS = "POST_1_8_5_MALFORMED_REVERTS"
UNKNOWN_STATUS = "UNKNOWN"

VERSION_FACTS = {
    "facts": [
        "Foundry v1.8.5 release (https://github.com/foundry-rs/foundry/releases/tag/v1.8.5, published 2026-10-05T18:46:58Z) compatibility note: \"Malformed values passed to `envOr` now revert instead of using the fallback\".",
        "PR #16924 (https://github.com/foundry-rs/foundry/pull/16924, \"fix(cheatcodes): surface parse errors from envOr\", merged 2026-10-03T10:22:42Z).",
        "Before 1.8.5 (the pre-fix cheatcode wrapped the parse result in `unwrap_or_else(|_| default)`), ANY parse failure (e.g. a typo'd address, \"24h\" for a uint, \"yes\" for a bool) silently returned the default. From 1.8.5 a malformed value reverts.",
        "On EVERY version, a variable that is SET BUT EMPTY still returns the default for the non-string SCALAR overloads (address, uint, int, bool, bytes32, bytes). Precision: for the `string` overload an empty value returns \"\" (not the default), and for the delimited ARRAY overloads an empty value returns an EMPTY ARRAY (not the default) - also silent, so say so, but do not claim the default is used there.",
    ],
    "foundry_v1_8_5_release": {
        "url": "https://github.com/foundry-rs/foundry/releases/tag/v1.8.5",
        "published": "2026-10-05T18:46:58Z",
        "compatibility_note": "Malformed values passed to `envOr` now revert instead of using the fallback",
    },
    "pr_16924": {
        "url": "https://github.com/foundry-rs/foundry/pull/16924",
        "title": "fix(cheatcodes): surface parse errors from envOr",
        "merged": "2026-10-03T10:22:42Z",
    },
    "pre_1_8_5": "Before 1.8.5 (the pre-fix cheatcode wrapped the parse result in `unwrap_or_else(|_| default)`), ANY parse failure (e.g. a typo'd address, \"24h\" for a uint, \"yes\" for a bool) silently returned the default.",
    "from_1_8_5": "From 1.8.5 a malformed value reverts.",
    "empty_values": "On EVERY version, a variable that is SET BUT EMPTY still returns the default for the non-string SCALAR overloads (address, uint, int, bool, bytes32, bytes). Precision: for the `string` overload an empty value returns \"\" (not the default), and for the delimited ARRAY overloads an empty value returns an EMPTY ARRAY (not the default) - also silent, so say so, but do not claim the default is used there.",
}

ENVOR_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*envOr\s*\(")
ROLE_RE = re.compile(
    r"OWNER|ADMIN|GOVERNOR|GOVERNANCE|MULTISIG|SAFE|TREASURY|GUARDIAN|"
    r"SIGNER|AUTHORITY|RELAYER|KEEPER|MINTER|PAUSER|UPGRADER|PROXY|"
    r"IMPLEMENTATION|ORACLE|FEED|RECIPIENT|BENEFICIARY|FEE_?RECEIVER",
    re.IGNORECASE,
)
PARAM_RE = re.compile(
    r"DELAY|TIMELOCK|FEE|BPS|CAP|LIMIT|THRESHOLD|SLIPPAGE|QUORUM|MAX_|MIN_|RATE",
    re.IGNORECASE,
)
GATE_RE = re.compile(r"FORK|SKIP|RUN_|ENABLE|INTEGRATION|LIVE", re.IGNORECASE)


def mask_comments_and_strings(src):
    out = []
    flags = [True] * len(src)
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                flags[i] = False
                i += 1
            if i < n:
                out.append("\n")
                flags[i] = False
                i += 1
            continue
        if c == "/" and nxt == "*":
            out.append(" ")
            flags[i] = False
            i += 1
            out.append(" ")
            flags[i] = False
            i += 1
            while i < n:
                c = src[i]
                nxt = src[i + 1] if i + 1 < n else ""
                out.append("\n" if c == "\n" else " ")
                flags[i] = False
                i += 1
                if c == "*" and nxt == "/":
                    out.append(" ")
                    flags[i] = False
                    i += 1
                    break
            continue
        if c in ("\"", "'"):
            quote = c
            out.append(" ")
            flags[i] = False
            i += 1
            escaped = False
            while i < n:
                c = src[i]
                out.append("\n" if c == "\n" else " ")
                flags[i] = False
                i += 1
                if escaped:
                    escaped = False
                elif c == "\\":
                    escaped = True
                elif c == quote:
                    break
            continue
        out.append(c)
        i += 1
    return "".join(out), flags


def find_matching(text, flags, open_index, open_char, close_char):
    depth = 0
    for i in range(open_index, len(text)):
        if not flags[i]:
            continue
        c = text[i]
        if c == open_char:
            depth += 1
        elif c == close_char:
            depth -= 1
            if depth == 0:
                return i
    return -1


def split_top_level_args(src, flags, start, end):
    args = []
    depth = 0
    arg_start = start
    pairs_open = "([{"
    pairs_close = ")]}"
    for i in range(start, end):
        if not flags[i]:
            continue
        c = src[i]
        if c in pairs_open:
            depth += 1
        elif c in pairs_close and depth > 0:
            depth -= 1
        elif c == "," and depth == 0:
            args.append(src[arg_start:i].strip())
            arg_start = i + 1
    args.append(src[arg_start:end].strip())
    return args


def line_number(src, pos):
    return src.count("\n", 0, pos) + 1


def statement_bounds(masked, flags, pos):
    start = 0
    for i in range(pos - 1, -1, -1):
        if flags[i] and masked[i] in ";{}":
            start = i + 1
            break
    end = len(masked)
    for i in range(pos, len(masked)):
        if flags[i] and masked[i] == ";":
            end = i + 1
            break
    return start, end


def previous_nonspace(text, index):
    i = index - 1
    while i >= 0 and text[i].isspace():
        i -= 1
    return text[i] if i >= 0 else ""


def next_nonspace(text, index):
    i = index + 1
    while i < len(text) and text[i].isspace():
        i += 1
    return text[i] if i < len(text) else ""


def find_assignment(masked, flags, start, end):
    depth = 0
    last = -1
    for i in range(start, end):
        if not flags[i]:
            continue
        c = masked[i]
        if c in "([{":
            depth += 1
        elif c in ")]}" and depth > 0:
            depth -= 1
        elif c == "=" and depth == 0:
            prev_c = previous_nonspace(masked, i)
            next_c = next_nonspace(masked, i)
            if prev_c in "=!<>" or next_c in "=>":
                continue
            last = i
    return last


def parse_assigned_variable(lhs):
    compact = re.sub(r"\s+", " ", lhs).strip()
    if not compact:
        return None, None
    match = re.search(
        r"([A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*(?:\s*\[[^\]]+\])?)\s*$",
        compact,
    )
    if not match:
        return None, None
    variable = re.sub(r"\s+", "", match.group(1))
    declared_type = compact[: match.start()].strip() or None
    if declared_type and declared_type in {"if", "while", "for", "return"}:
        declared_type = None
    return variable, declared_type


def function_spans(masked, flags):
    spans = []
    pattern = re.compile(r"\b(function\s+([A-Za-z_][A-Za-z0-9_]*)|constructor)\b")
    for match in pattern.finditer(masked):
        name = match.group(2) or "constructor"
        open_brace = -1
        i = match.end()
        while i < len(masked):
            if flags[i] and masked[i] == ";":
                break
            if flags[i] and masked[i] == "{":
                open_brace = i
                break
            i += 1
        if open_brace == -1:
            continue
        close_brace = find_matching(masked, flags, open_brace, "{", "}")
        if close_brace != -1:
            spans.append({"name": name, "start": match.start(), "body_start": open_brace, "end": close_brace})
    return spans


def function_for_pos(spans, pos):
    for span in spans:
        if span["start"] <= pos <= span["end"]:
            return span
    return None


def next_code_pos(text, flags, pos, limit):
    i = pos
    while i < limit and (not flags[i] or text[i].isspace()):
        i += 1
    return i if i < limit else -1


def if_spans(masked, flags, start, end):
    spans = []
    pattern = re.compile(r"\bif\s*\(")
    for match in pattern.finditer(masked, start, end):
        open_paren = masked.find("(", match.start(), match.end())
        if open_paren == -1:
            continue
        close_paren = find_matching(masked, flags, open_paren, "(", ")")
        if close_paren == -1 or close_paren > end:
            continue
        body_start = next_code_pos(masked, flags, close_paren + 1, end)
        if body_start == -1:
            continue
        if flags[body_start] and masked[body_start] == "{":
            body_end = find_matching(masked, flags, body_start, "{", "}")
            if body_end == -1:
                continue
            body_end += 1
        else:
            body_end = end
            for i in range(body_start, end):
                if flags[i] and masked[i] == ";":
                    body_end = i + 1
                    break
        spans.append(
            {
                "condition_start": open_paren + 1,
                "condition_end": close_paren,
                "body_start": body_start,
                "body_end": body_end,
            }
        )
    return spans


def body_has_early_exit(masked_body):
    return bool(re.search(r"\breturn\b|\.\s*skip\s*\(", masked_body))


def condition_mentions_variable(condition, variable):
    if not variable:
        return False
    escaped = re.escape(variable)
    if "." in variable or "[" in variable:
        return bool(re.search(escaped, condition))
    return bool(re.search(r"(?<![A-Za-z0-9_])" + escaped + r"(?![A-Za-z0-9_])", condition))


def call_controls_early_exit(masked, flags, call_start, call_end, variable, fn_span):
    start = fn_span["body_start"] if fn_span else 0
    end = fn_span["end"] if fn_span else len(masked)
    for span in if_spans(masked, flags, start, end):
        body = masked[span["body_start"] : span["body_end"]]
        if not body_has_early_exit(body):
            continue
        if span["condition_start"] <= call_start <= span["condition_end"]:
            return True, "inline_condition"
        if span["condition_start"] > call_end:
            condition = masked[span["condition_start"] : span["condition_end"]]
            if condition_mentions_variable(condition, variable):
                return True, "assigned_variable"
    return False, None


def unquote_key(raw):
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] in ("\"", "'") and raw[-1] == raw[0]:
        return raw[1:-1]
    return raw


def name_haystack(key, variable):
    values = []
    if key:
        values.append(key)
    if variable:
        values.append(variable)
        values.append(variable.split(".")[-1])
    return " ".join(values)


def is_role_like(key, variable):
    return bool(ROLE_RE.search(name_haystack(key, variable)))


def is_gasish(key, variable):
    return bool(re.search(r"\bGAS\b|GAS_?LIMIT|gasLimit", name_haystack(key, variable), re.IGNORECASE))


def is_privileged_param(key, variable):
    haystack = name_haystack(key, variable)
    return bool(PARAM_RE.search(haystack)) and not is_gasish(key, variable)


def is_bool_default(expr):
    cleaned = expr.strip()
    return bool(re.fullmatch(r"(true|false)", cleaned, re.IGNORECASE)) or bool(
        re.fullmatch(r"bool\s*\(\s*(true|false)\s*\)", cleaned, re.IGNORECASE)
    )


def is_nonzero_default(expr):
    cleaned = expr.strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
    if lowered in {"false", "address(0)", "uint256(0)", "uint(0)", "int256(0)", "int(0)", "0"}:
        return False
    cast_match = re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\s*\(\s*([0-9][0-9_]*)\s*\)", cleaned)
    if cast_match:
        return int(cast_match.group(1).replace("_", "")) != 0
    number_match = re.match(r"([0-9][0-9_]*)", cleaned)
    if number_match:
        return int(number_match.group(1).replace("_", "")) != 0
    if re.fullmatch(r"0x[0-9a-fA-F]+", cleaned):
        return int(cleaned, 16) != 0
    return bool(re.search(r"[A-Za-z_]", cleaned))


def default_sub_reason(expr):
    cleaned = " ".join(expr.strip().split())
    lowered = cleaned.lower()
    if re.search(r"\baddress\s*\(\s*0\s*\)", cleaned) or re.fullmatch(r"0x0{40}", lowered):
        return "ZERO_ADDRESS_DEFAULT"
    if (
        re.search(r"\.\s*addr\s*\(", cleaned)
        or "msg.sender" in lowered
        or "tx.origin" in lowered
        or re.search(r"deployer|sender|broadcaster", lowered)
    ):
        return "DEPLOYER_DEFAULT"
    if re.search(r"\b0x[0-9a-fA-F]{40}\b", cleaned) or re.search(
        r"\baddress\s*\(\s*0x[0-9a-fA-F]{40}\s*\)", cleaned
    ):
        return "HARDCODED_ADDRESS_DEFAULT"
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", cleaned):
        return "HARDCODED_ADDRESS_DEFAULT"
    return "GENERIC_DEFAULT"


def infer_empty_value_behavior(arg_count, declared_type, default_expr):
    if arg_count >= 3:
        return "empty_array"
    type_text = (declared_type or "").lower()
    default_text = default_expr.strip()
    if re.search(r"\bstring\b", type_text) or re.match(r"^(['\"]|string\s*\()", default_text):
        return False
    scalar_type_re = r"\b(address|bool|u?int(?:\d+)?|bytes32|bytes)\b"
    if re.search(scalar_type_re, type_text):
        return True
    if is_bool_default(default_text):
        return True
    if re.match(r"^(address|bool|u?int(?:\d+)?|bytes32|bytes)\s*\(", default_text):
        return True
    if re.search(r"\.\s*addr\s*\(", default_text) or re.search(r"\b0x[0-9a-fA-F]{40}\b", default_text):
        return True
    if re.match(r"^[0-9][0-9_]*(\s|$|\))", default_text):
        return True
    return "unknown"


def file_kind(root_abs, path):
    rel = os.path.relpath(path, root_abs)
    lower_name = os.path.basename(path).lower()
    parts = {p.lower() for p in rel.split(os.sep)}
    if lower_name.endswith(".t.sol") or "test" in parts or "tests" in parts:
        return "test"
    if lower_name.endswith(".s.sol") or "script" in parts or "scripts" in parts:
        return "script"
    return "other"


def snippet_for(src, start, end):
    snippet = " ".join(src[start:end].strip().split())
    if len(snippet) > 240:
        return snippet[:237] + "..."
    return snippet


def classify_call(key, variable, default_expr, kind, controls_exit, control_kind, declared_type):
    haystack = name_haystack(key, variable)
    boolish = is_bool_default(default_expr) or (declared_type and re.search(r"\bbool\b", declared_type))
    if controls_exit and (boolish or control_kind == "inline_condition" or GATE_RE.search(haystack)):
        return "ENVOR_TEST_GATE_SILENT_SKIP", "MEDIUM", "TEST_GATE_EARLY_EXIT"

    if is_role_like(key, variable):
        severity = "HIGH"  # MUTATION_TARGET_PRIVILEGED_LIVE_DEFAULT
        if kind != "script":
            severity = "MEDIUM"
        return "ENVOR_PRIVILEGED_LIVE_DEFAULT", severity, default_sub_reason(default_expr)

    if kind == "script" and is_privileged_param(key, variable) and is_nonzero_default(default_expr):
        return "ENVOR_PRIVILEGED_PARAM_LIVE_DEFAULT", "MEDIUM", "NONZERO_PARAM_DEFAULT"

    return "ENVOR_BENIGN_DEFAULT", "INFO", None


def scan_file(root_abs, path, malformed_value_falls_back):
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        src = handle.read()
    masked, flags = mask_comments_and_strings(src)
    spans = function_spans(masked, flags)
    findings = []
    kind = file_kind(root_abs, path)

    for match in ENVOR_CALL_RE.finditer(masked):
        call_start = match.start()
        open_paren = match.end() - 1
        close_paren = find_matching(masked, flags, open_paren, "(", ")")
        if close_paren == -1:
            continue
        args = split_top_level_args(src, flags, open_paren + 1, close_paren)
        if len(args) < 2:
            continue
        key = unquote_key(args[0])
        default_expr = args[2] if len(args) >= 3 else args[1]
        stmt_start, stmt_end = statement_bounds(masked, flags, call_start)
        assignment = find_assignment(masked, flags, stmt_start, call_start)
        variable = None
        declared_type = None
        if assignment != -1:
            variable, declared_type = parse_assigned_variable(src[stmt_start:assignment])
        fn_span = function_for_pos(spans, call_start)
        controls_exit, control_kind = call_controls_early_exit(
            masked, flags, call_start, close_paren, variable, fn_span
        )
        code, severity, sub_reason = classify_call(
            key, variable, default_expr, kind, controls_exit, control_kind, declared_type
        )
        finding = {
            "code": code,
            "severity": severity,
            "sub_reason": sub_reason,
            "file": os.path.relpath(path, root_abs),
            "line": line_number(src, match.start()),
            "function": fn_span["name"] if fn_span else None,
            "variable": variable,
            "key": key,
            "default_expr": default_expr.strip(),
            "file_kind": kind,
            "empty_value_falls_back": infer_empty_value_behavior(len(args), declared_type, default_expr),
            "malformed_value_falls_back": malformed_value_falls_back,
            "snippet": snippet_for(src, stmt_start, stmt_end),
        }
        subject = f"environment key `{key}`" if key else "an environment key"
        if code == "ENVOR_TEST_GATE_SILENT_SKIP":
            finding["why"] = (
                f"The test gate uses a default for {subject} and can exit early when the "
                "configuration is absent, so the test can silently skip its assertions."
            )
        elif code in {"ENVOR_PRIVILEGED_LIVE_DEFAULT", "ENVOR_PRIVILEGED_PARAM_LIVE_DEFAULT"}:
            finding["why"] = (
                f"The script supplies `{default_expr.strip()}` for {subject} when configuration "
                "is absent, so a privileged live parameter can be selected without an explicit value."
            )
        else:
            finding["why"] = (
                f"This `envOr` call substitutes `{default_expr.strip()}` for {subject}, which can "
                "hide that the expected configuration was not supplied."
            )
        findings.append(finding)
    return findings


def iter_solidity_files(root_abs):
    for current, dirs, files in os.walk(root_abs):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            if name.endswith(".sol"):
                yield os.path.join(current, name)


def parse_semver(text):
    if not text:
        return None
    match = re.search(r"v?(\d+)\.(\d+)\.(\d+)", text)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def detect_forge_version(cli_version):
    if cli_version:
        return cli_version
    try:
        proc = subprocess.run(
            ["forge", "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return "unknown"
    combined = " ".join([proc.stdout or "", proc.stderr or ""]).strip()
    parsed = parse_semver(combined)
    if parsed:
        return ".".join(str(part) for part in parsed)
    return "unknown"


def toolchain_status(forge_version):
    parsed = parse_semver(forge_version)
    if not parsed:
        return UNKNOWN_STATUS
    if parsed < (1, 8, 5):
        return PRE_STATUS
    return POST_STATUS


def malformed_behavior(status):
    if status == PRE_STATUS:
        return True
    if status == POST_STATUS:
        return False
    return "unknown"


def validate_output_path(output_path, root_abs):
    out_abs = os.path.realpath(os.path.abspath(os.path.expanduser(output_path)))
    try:
        if os.path.commonpath([root_abs, out_abs]) == root_abs:
            return None, "output path must not be inside scanned root {}".format(root_abs)
    except ValueError as exc:
        return None, "invalid output path: {}".format(exc)
    return out_abs, None


def build_report(root_abs, forge_version, status, findings, scanned_files):
    severity_counts = Counter(f["severity"] for f in findings)
    code_counts = Counter(f["code"] for f in findings)
    errors = [] if scanned_files else ["no Solidity files found"]
    return {
        "schema": "openwatch.findings.v1",
        "tool": TOOL,
        "version": VERSION,
        "root": root_abs,
        "status": "error" if errors else ("review-needed" if findings else "pass"),
        "forge_version": forge_version,
        "toolchain_status": status,
        "version_facts": VERSION_FACTS,
        "counts_by_severity": {
            "HIGH": severity_counts.get("HIGH", 0),
            "MEDIUM": severity_counts.get("MEDIUM", 0),
            "LOW": severity_counts.get("LOW", 0),
            "INFO": severity_counts.get("INFO", 0),
        },
        "counts_by_code": dict(sorted(code_counts.items())),
        "scanned_files": scanned_files,
        "findings": sorted(findings, key=lambda item: (item["file"], item["line"], item["code"])),
        "errors": errors,
    }


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Detect Foundry vm.envOr silent fallback hazards.")
    parser.add_argument("root")
    parser.add_argument("--output", metavar="PATH")
    parser.add_argument("--forge-version", metavar="X.Y.Z")
    parser.add_argument("--enforce", action="store_true")
    return parser.parse_args(argv)


def main(argv):
    args = parse_args(argv)
    root_abs = os.path.realpath(os.path.abspath(args.root))
    if not os.path.isdir(root_abs):
        print("error: root must be an existing directory: {}".format(root_abs), file=sys.stderr)
        return 2

    forge_version = detect_forge_version(args.forge_version)
    status = toolchain_status(forge_version)
    malformed = malformed_behavior(status)

    findings = []
    scanned_files = 0
    for path in iter_solidity_files(root_abs):
        scanned_files += 1
        findings.extend(scan_file(root_abs, path, malformed))

    report = display_paths(
        build_report(root_abs, forge_version, status, findings, scanned_files),
        root_abs,
        args.root,
    )

    counts = report["counts_by_severity"]
    print(
        "{}: scanned {} Solidity files; findings HIGH={} MEDIUM={} LOW={} INFO={}; status={}".format(
            TOOL,
            scanned_files,
            counts["HIGH"],
            counts["MEDIUM"],
            counts["LOW"],
            counts["INFO"],
            status,
        ),
        file=sys.stderr,
    )

    if args.output:
        out_abs, error = validate_output_path(args.output, root_abs)
        if error:
            print("error: {}".format(error), file=sys.stderr)
            return 2
        parent = os.path.dirname(out_abs)
        os.makedirs(parent, exist_ok=True)
        with open(out_abs, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, sort_keys=True)
            handle.write("\n")
    else:
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")

    if args.enforce and counts["HIGH"] > 0:
        return 1
    if report["status"] == "error":
        return 2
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
