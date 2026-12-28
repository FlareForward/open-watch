#!/usr/bin/env python3
"""
detect.py - FHE Returned-Handle ACL-Provenance Audit

Heuristic identifier-binding dataflow scanner for Solidity source, built to
find the class of defect documented in GHSA-29h2-jr22-frmh: an encrypted
handle VALUE returned by an untrusted external party is consumed at a use
site without an intervening ACL/authorization check on that SAME value.

This is NOT a solc-AST / IR pass. It is a lightweight source-level heuristic
that tokenizes Solidity into per-function statements (in source order) and
binds an identifier name to the return value of a handle-producing call,
then walks forward through statements looking for either (a) an ACL-check
call that names the same identifier, which clears the binding, or (b) a use
of the same identifier with no such check first, which is the finding.

It is a LEAD GENERATOR, not a verdict. See README.md for what a finding does
and does not prove. A finding must never gate a merge on its own.

Read-only: this script never writes to, modifies, or deletes anything it
scans. Python 3, standard library only. No solc, no slither, no third-party
imports, no network calls.

There is no skip list, ignore list, allowlist, suppression flag, waiver
mechanism, or date cutoff anywhere in this tool, and none should ever be
added.
"""

import argparse
import json
import os
import re
import sys

# ---------------------------------------------------------------------------
# Configuration surface. This is the ONLY configurable behavior in the tool
# (which member names count as "handle-producing", and which call names
# count as an "ACL check"). It is not a suppression mechanism: widening or
# narrowing these lists changes what is DETECTED, never whether a detected
# finding is reported.
# ---------------------------------------------------------------------------

# member name -> default rule id for a producer call whose return value is
# bound to an identifier.
DEFAULT_PRODUCERS = {
    "confidentialBalanceOf": "FHE-001",
    "onConfidentialTransferReceived": "FHE-002",
}

# substrings of call names that count as an ACL/authorization check on the
# identifier they are invoked with (e.g. FHE.isSenderAllowed(handle)).
DEFAULT_ACL_MARKERS = [
    "isSenderAllowed",
    "isAllowed",
    "requireAllowed",
    "aclCheck",
    "checkAccess",
]

RULE_META = {
    "FHE-001": ("UNAUTHORIZED_RETURNED_HANDLE_USE", "HIGH"),
    "FHE-002": ("CALLBACK_EBOOL_DRIVES_REFUND_UNCHECKED", "HIGH"),
}

STATUS_NO_FILES = ("NO_SOLIDITY_FILES_FOUND", "ERROR")
STATUS_UNPARSEABLE = ("UNPARSEABLE", "ERROR")
STATUS_FILES_SCANNED = ("FILES_SCANNED", "INFO")


# ---------------------------------------------------------------------------
# Comment/string stripping (length-preserving, so line numbers stay correct)
# ---------------------------------------------------------------------------

def strip_comments(source):
    out = []
    i = 0
    n = len(source)
    in_line_comment = False
    in_block_comment = False
    in_string = False
    string_char = ""
    while i < n:
        c = source[i]
        c2 = source[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if c == "\n":
                in_line_comment = False
                out.append(c)
            else:
                out.append(" ")
            i += 1
            continue

        if in_block_comment:
            if c == "*" and c2 == "/":
                out.append("  ")
                in_block_comment = False
                i += 2
                continue
            out.append("\n" if c == "\n" else " ")
            i += 1
            continue

        if in_string:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if c == string_char:
                in_string = False
            i += 1
            continue

        if c == "/" and c2 == "/":
            in_line_comment = True
            out.append("  ")
            i += 2
            continue

        if c == "/" and c2 == "*":
            in_block_comment = True
            out.append("  ")
            i += 2
            continue

        if c == '"' or c == "'":
            in_string = True
            string_char = c
            out.append(c)
            i += 1
            continue

        out.append(c)
        i += 1

    return "".join(out)


# ---------------------------------------------------------------------------
# Function extraction (brace matching, not a full grammar)
# ---------------------------------------------------------------------------

FUNC_RE = re.compile(r"function\s+([A-Za-z_]\w*)\s*\(")


def iter_functions(source):
    """Yield (name, body_text, body_start_offset) for each function with a
    body (interface/abstract declarations with no '{' before ';' are
    skipped)."""
    for m in FUNC_RE.finditer(source):
        name = m.group(1)
        paren_start = source.find("(", m.start())
        if paren_start == -1:
            continue
        depth = 0
        j = paren_start
        n = len(source)
        while j < n:
            if source[j] == "(":
                depth += 1
            elif source[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        else:
            continue

        k = j + 1
        brace_start = None
        while k < n:
            if source[k] == ";":
                break
            if source[k] == "{":
                brace_start = k
                break
            k += 1
        if brace_start is None:
            continue

        depth = 0
        p = brace_start
        while p < n:
            if source[p] == "{":
                depth += 1
            elif source[p] == "}":
                depth -= 1
                if depth == 0:
                    break
            p += 1
        else:
            continue

        body = source[brace_start + 1 : p]
        yield name, body, brace_start + 1


# ---------------------------------------------------------------------------
# Statement splitting (order-preserving, offset-tracked)
# ---------------------------------------------------------------------------

def split_statements_with_offsets(body):
    stmts = []
    current = []
    start = 0
    paren_depth = 0

    for i, ch in enumerate(body):
        if not current:
            start = i
        if ch == "(":
            paren_depth += 1
            current.append(ch)
        elif ch == ")":
            paren_depth -= 1
            current.append(ch)
        elif ch == ";" and paren_depth <= 0:
            current.append(ch)
            stmts.append(("".join(current), start))
            current = []
        elif ch in "{}" and paren_depth <= 0:
            if current and "".join(current).strip():
                stmts.append(("".join(current), start))
            current = []
            stmts.append((ch, i))
        else:
            current.append(ch)

    if current and "".join(current).strip():
        stmts.append(("".join(current), start))

    return stmts


# ---------------------------------------------------------------------------
# Identifier-binding dataflow scan
# ---------------------------------------------------------------------------

ASSIGN_RE = re.compile(
    r"^\s*(?:[A-Za-z_]\w*(?:\s*<[^>]*>)?(?:\[\])?\s+)?([A-Za-z_]\w*)\s*=\s*(?!=)"
)


def build_producer_re(producers):
    names = sorted(producers.keys(), key=len, reverse=True)
    return re.compile(r"\.\s*(" + "|".join(re.escape(p) for p in names) + r")\s*\(")


def build_acl_re(markers):
    return re.compile("|".join(re.escape(a) for a in markers))


def scan_source(clean_text, producers, acl_markers):
    """Return a list of finding dicts. clean_text must already have comments
    and strings stripped/neutralized by strip_comments()."""
    findings = []
    producer_re = build_producer_re(producers)
    acl_re = build_acl_re(acl_markers)

    for func_name, body, body_offset in iter_functions(clean_text):
        stmts = split_statements_with_offsets(body)
        n = len(stmts)
        for idx in range(n):
            stmt, off = stmts[idx]
            pm = producer_re.search(stmt)
            if not pm:
                continue
            am = ASSIGN_RE.match(stmt)
            if not am:
                continue
            ident = am.group(1)
            producer_name = pm.group(1)
            rule_id = producers[producer_name]
            ident_re = re.compile(r"\b" + re.escape(ident) + r"\b")

            for j in range(idx + 1, n):
                stmt2, off2 = stmts[j]
                if not ident_re.search(stmt2):
                    continue
                if acl_re.search(stmt2):
                    # ACL/authorization check present on this identifier
                    # before any use -> binding cleared, not a finding.
                    break
                use_line = clean_text.count("\n", 0, body_offset + off2) + 1
                bind_line = clean_text.count("\n", 0, body_offset + off) + 1
                findings.append(
                    {
                        "rule_id": rule_id,
                        "identifier": ident,
                        "producer": producer_name,
                        "function": func_name,
                        "bind_line": bind_line,
                        "use_line": use_line,
                        "why": (
                            f"Function `{func_name}` uses encrypted handle `{ident}` returned by "
                            f"`{producer_name}` before a recognized access check binds that handle "
                            "to an allowed caller."
                        ),
                    }
                )
                break

    return findings


# ---------------------------------------------------------------------------
# File collection
# ---------------------------------------------------------------------------

def collect_sol_files(path):
    files = []
    if os.path.isfile(path):
        if path.endswith(".sol"):
            files.append(path)
        return files
    if os.path.isdir(path):
        for root, dirs, names in os.walk(path):
            dirs[:] = sorted(d for d in dirs if not d.startswith("."))
            for name in sorted(names):
                if name.endswith(".sol"):
                    files.append(os.path.join(root, name))
    return files


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_producers_arg(raw, default):
    if not raw:
        return dict(default)
    out = {}
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" in part:
            member, rule = part.split(":", 1)
            member = member.strip()
            rule = rule.strip()
        else:
            member = part
            rule = default.get(member, "FHE-001")
        out[member] = rule
        if rule not in RULE_META:
            RULE_META[rule] = ("UNAUTHORIZED_RETURNED_HANDLE_USE", "HIGH")
    return out


def parse_acl_markers_arg(raw, default):
    if not raw:
        return list(default)
    return [p.strip() for p in raw.split(",") if p.strip()]


def render_summary(counts):
    return (
        "SUMMARY files_scanned={files_scanned} HIGH={HIGH} ERROR={ERROR} "
        "findings={findings}".format(**counts)
    )


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="check.py",
        description=(
            "FHE returned-handle ACL-provenance heuristic scanner "
            "(GHSA-29h2-jr22-frmh class)."
        ),
    )
    ap.add_argument("path", help="Solidity file or directory to scan")
    ap.add_argument("--json", action="store_true", help="retained as a no-op; JSON is the default")
    ap.add_argument("--human", action="store_true", help="emit the legacy text report")
    ap.add_argument(
        "--enforce",
        action="store_true",
        help="exit 1 if any HIGH or ERROR status was emitted, else exit 0",
    )
    ap.add_argument(
        "--producers",
        default=None,
        help=(
            "override handle-producing member list, e.g. "
            "'confidentialBalanceOf:FHE-001,onConfidentialTransferReceived:FHE-002'"
        ),
    )
    ap.add_argument(
        "--acl-markers",
        default=None,
        help="override comma-separated ACL/authorization check name substrings",
    )
    args = ap.parse_args(argv)

    producers = parse_producers_arg(args.producers, DEFAULT_PRODUCERS)
    acl_markers = parse_acl_markers_arg(args.acl_markers, DEFAULT_ACL_MARKERS)

    statuses = []
    findings = []

    if not os.path.exists(args.path):
        statuses.append(
            {
                "code": STATUS_NO_FILES[0],
                "severity": STATUS_NO_FILES[1],
                "detail": "path does not exist: %s" % args.path,
            }
        )
        sol_files = []
    else:
        sol_files = collect_sol_files(args.path)

    if os.path.exists(args.path) and not sol_files:
        statuses.append(
            {
                "code": STATUS_NO_FILES[0],
                "severity": STATUS_NO_FILES[1],
                "detail": "no .sol files found under: %s" % args.path,
            }
        )

    for f in sol_files:
        try:
            with open(f, "r", encoding="utf-8", errors="replace") as fh:
                raw_text = fh.read()
        except OSError as e:
            statuses.append(
                {
                    "code": STATUS_UNPARSEABLE[0],
                    "severity": STATUS_UNPARSEABLE[1],
                    "file": f,
                    "detail": "read error: %s" % e,
                }
            )
            continue

        try:
            clean = strip_comments(raw_text)
            file_findings = scan_source(clean, producers, acl_markers)
        except Exception as e:  # heuristic parser: never let one bad file crash the scan
            statuses.append(
                {
                    "code": STATUS_UNPARSEABLE[0],
                    "severity": STATUS_UNPARSEABLE[1],
                    "file": f,
                    "detail": "parse error: %s" % e,
                }
            )
            continue

        for fnd in file_findings:
            fnd["file"] = f
            findings.append(fnd)

    if sol_files:
        statuses.append(
            {
                "code": STATUS_FILES_SCANNED[0],
                "severity": STATUS_FILES_SCANNED[1],
                "detail": "%d Solidity file(s) scanned under: %s"
                % (len(sol_files), args.path),
            }
        )

    for fnd in findings:
        name, sev = RULE_META.get(fnd["rule_id"], ("UNKNOWN_RULE", "HIGH"))
        statuses.append(
            {
                "code": fnd["rule_id"],
                "name": name,
                "severity": sev,
                "file": fnd["file"],
                "function": fnd["function"],
                "identifier": fnd["identifier"],
                "producer": fnd["producer"],
                "bind_line": fnd["bind_line"],
                "use_line": fnd["use_line"],
            }
        )

    high_count = sum(1 for s in statuses if s.get("severity") == "HIGH")
    error_count = sum(1 for s in statuses if s.get("severity") == "ERROR")
    counts = {
        "files_scanned": len(sol_files),
        "HIGH": high_count,
        "ERROR": error_count,
        "findings": high_count,
    }
    status = (
        "ERRORS_PRESENT"
        if error_count
        else ("FINDINGS_PRESENT" if high_count else "NO_FINDINGS")
    )

    if not args.human:
        payload = {
            "schema": "openwatch.findings.v1",
            "status": status,
            "path": args.path,
            "statuses": statuses,
            "summary": counts,
            "findings": findings,
            "errors": [
                s.get("detail", s["code"])
                for s in statuses
                if s.get("severity") == "ERROR"
            ],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("FHE Returned-Handle ACL-Provenance Audit")
        print("scanned: %s" % args.path)
        print("")
        summary_line = render_summary(counts)
        print(summary_line)
        print("")

        high_and_error = [
            s for s in statuses if s.get("severity") in ("HIGH", "ERROR")
        ]
        if high_and_error:
            for s in high_and_error:
                print("[%s] %s" % (s["severity"], s["code"]))
                for key in (
                    "name",
                    "file",
                    "function",
                    "identifier",
                    "producer",
                    "bind_line",
                    "use_line",
                    "detail",
                ):
                    if key in s:
                        print("  %s: %s" % (key, s[key]))
                print("")
        else:
            print("no HIGH or ERROR statuses.")
            print("")

        info = [s for s in statuses if s.get("severity") == "INFO"]
        for s in info:
            print("[%s] %s: %s" % (s["severity"], s["code"], s.get("detail", "")))
        if info:
            print("")

        print("--- end of findings ---")
        print("")
        print(summary_line)

    if error_count:
        return 2
    if args.enforce:
        return 1 if high_count > 0 else 0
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
    sys.exit(main())
