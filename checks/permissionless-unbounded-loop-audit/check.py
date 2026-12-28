#!/usr/bin/env python3
"""Read-only Solidity detector: loops whose iteration count is controlled by permissionless callers.

Finds a queue-funding class of bug where an attacker calls a permissionless function many
times to grow a state array, then a later loop over that array exceeds the block gas limit and the
function becomes permanently uncallable. Value conservation reviews miss this entirely because no
value is lost; only liveness dies.

stdlib only. Never writes to the audited tree.
"""
import argparse
import json
import os
import re
import sys

# Modifiers / guards that make a function NOT permissionless.
ACCESS_MODIFIER = re.compile(
    r"\b(only[A-Z]\w*|onlyRole\s*\(|requiresAuth|auth\b|restricted\b|nonReentrantAdmin)"
)
SENDER_GUARD = re.compile(
    r"(require\s*\(\s*msg\.sender\s*==|if\s*\(\s*msg\.sender\s*!=[^)]*\)\s*revert)"
)
# Dynamic state arrays only: `Type[] visibility name;` (no fixed size between the brackets).
STATE_ARRAY = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*\[\s*\]\s+(?:public\s+|private\s+|internal\s+)?([A-Za-z_]\w*)\s*;",
    re.M,
)
FUNC_HEADER = re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(")


def strip_noise(src):
    """Remove comments and string literals so they cannot create false matches."""
    src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    src = re.sub(r'"(?:\\.|[^"\\])*"', '""', src)
    src = re.sub(r"'(?:\\.|[^'\\])*'", "''", src)
    return src


def match_block(src, open_idx):
    """Return (body, end_index) for the brace block starting at/after open_idx."""
    i = src.find("{", open_idx)
    if i < 0:
        return None, len(src)
    depth = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[i + 1 : j], j
    return src[i + 1 :], len(src)


def paren_span(src, start):
    """Return (contents, index_after_close) of the parenthesis group starting at/after start."""
    i = src.find("(", start)
    if i < 0:
        return "", start
    depth = 0
    for j in range(i, len(src)):
        if src[j] == "(":
            depth += 1
        elif src[j] == ")":
            depth -= 1
            if depth == 0:
                return src[i + 1 : j], j + 1
    return src[i + 1 :], len(src)


def parse_functions(src):
    """Yield dicts describing each function: name, header, params, body, line."""
    out = []
    for m in FUNC_HEADER.finditer(src):
        params, after = paren_span(src, m.start())
        # Header runs from `function` to the opening brace (or `;` for an unimplemented fn).
        brace = src.find("{", after)
        semi = src.find(";", after)
        if brace < 0 or (semi != -1 and semi < brace):
            continue  # interface / abstract declaration, no body
        header = src[m.start() : brace]
        body, end = match_block(src, after)
        names = set(re.findall(r"([A-Za-z_]\w*)\s*(?:,|$)", params))
        for p in params.split(","):
            toks = p.strip().split()
            if len(toks) >= 2:
                names.add(toks[-1])
        out.append(
            {
                "name": m.group(1),
                "header": header,
                "params": {n for n in names if n},
                "body": body or "",
                "line": src[: m.start()].count("\n") + 1,
                "start": m.start(),
                "end": end,
            }
        )
    return out


def is_permissionless(fn):
    header = fn["header"]
    if not re.search(r"\b(external|public)\b", header):
        return False
    if re.search(r"\b(view|pure)\b", header):
        return False  # off-chain reads cannot be gas-griefed into a protocol halt
    if ACCESS_MODIFIER.search(header):
        return False
    if SENDER_GUARD.search(fn["body"]):
        return False
    return True


def find_loops(body):
    """Yield (kind, condition, loop_body, offset) for each for/while loop."""
    for m in re.finditer(r"\b(for|while)\s*\(", body):
        cond, after = paren_span(body, m.start())
        loop_body, _ = match_block(body, after)
        yield m.group(1), cond, loop_body or "", m.start()


def bounded(cond, loop_body, params, consts):
    """A loop is bounded if its exit is controlled by a caller-supplied cap or a constant."""
    bounds = params | consts
    # Comparison against a parameter or constant anywhere in the condition.
    for ident in re.findall(r"[A-Za-z_]\w*", cond):
        if ident in bounds:
            return True
    # Numeric literal bound, e.g. `i < 100`.
    if re.search(r"[<>]=?\s*\d+", cond):
        return True
    # `break` whose guard references a parameter or constant.
    for bm in re.finditer(r"if\s*\(", loop_body):
        bcond, after = paren_span(loop_body, bm.start())
        tail = loop_body[after : after + 120]
        if "break" in tail and any(i in bounds for i in re.findall(r"[A-Za-z_]\w*", bcond)):
            return True
    return False


def audit_source(path, src):
    findings = []
    clean = strip_noise(src)
    functions = parse_functions(clean)

    arrays = {m.group(2) for m in STATE_ARRAY.finditer(clean)}
    consts = set(re.findall(r"\b(?:constant|immutable)\s+([A-Za-z_]\w*)", clean))
    consts |= set(re.findall(r"\b[A-Za-z_]\w*\s+(?:constant|immutable)\s+([A-Za-z_]\w*)", clean))

    # Which dynamic arrays can any permissionless caller grow?
    growable = set()
    for fn in functions:
        if not is_permissionless(fn):
            continue
        for arr in arrays:
            if re.search(rf"\b{re.escape(arr)}\s*\.\s*push\s*\(", fn["body"]):
                growable.add(arr)

    if not growable:
        return findings

    for fn in functions:
        if re.search(r"\b(view|pure)\b", fn["header"]):
            continue
        for kind, cond, loop_body, off in find_loops(fn["body"]):
            if bounded(cond, loop_body, fn["params"], consts):
                continue
            touched = sorted(
                a
                for a in growable
                if re.search(rf"\b{re.escape(a)}\s*(\.\s*length|\[)", cond + loop_body)
            )
            if not touched:
                continue
            line = fn["line"] + fn["body"][:off].count("\n")
            findings.append(
                {
                    "type": "finding",
                    "detector_id": "permissionless-unbounded-loop-audit.unbounded_growth_loop",
                    "severity": "medium",
                    "file": path,
                    "line": line,
                    "function": fn["name"],
                    "reason": (
                        f"`{kind}` loop in {fn['name']}() iterates over {', '.join(touched)}, which "
                        f"any caller can grow without limit, and has no caller-supplied cap, "
                        f"constant bound, or bounded break. Enough cheap entries make this "
                        f"function exceed the block gas limit permanently."
                    ),
                    "localized_step": f"{path}:{line} ({fn['name']})",
                    "evidence": {"loop_condition": cond.strip()[:200], "growable_arrays": touched},
                    "proposed_retry": (
                        "Add a caller-supplied max-iterations parameter and process the queue in "
                        "bounded chunks, plus a minimum entry size so dust cannot be used to pad it."
                    ),
                    "proposed_rollback": None,
                    "proposed_fix_diff": None,
                    "review_required": True,
                }
            )
    return findings


def collect(target):
    if os.path.isfile(target):
        return [target] if target.endswith(".sol") else []
    out = []
    for root, dirs, files in os.walk(target):
        dirs[:] = [
            d for d in dirs if d not in {"lib", "node_modules", "out", "cache", ".git", "test"}
        ]
        out.extend(os.path.join(root, f) for f in files if f.endswith(".sol"))
    return sorted(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("target", help="Solidity file or directory (read-only)")
    ap.add_argument("--json", action="store_true", help="retained as a no-op; JSON is the default")
    ap.add_argument("--human", action="store_true", help="emit the legacy text report")
    args = ap.parse_args()

    files = collect(args.target)
    findings = []
    errors = [] if files else ["no Solidity files found"]
    for path in files:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                findings.extend(audit_source(path, fh.read()))
        except OSError as exc:
            errors.append(f"could not read {path}: {exc}")

    report = {
        "schema": "openwatch.findings.v1",
        "detector_id": "permissionless-unbounded-loop-audit",
        "status": "ERRORS_PRESENT" if errors else ("FINDINGS_PRESENT" if findings else "NO_FINDINGS"),
        "summary": {"files_scanned": len(files), "findings": len(findings)},
        "findings": findings,
        "errors": errors,
    }

    if args.human and errors:
        for error in errors:
            print(f"[ERROR] {error}")
    elif args.human and not findings:
        print("permissionless-unbounded-loop-audit: no findings")
    elif args.human:
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['localized_step']}\n    {f['reason']}\n")
        print(f"{len(findings)} finding(s)")
    else:
        print(json.dumps(report, indent=2, sort_keys=True))
    if errors:
        return 2
    return 1 if findings else 0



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
