#!/usr/bin/env python3
"""Self-test for approval-holder-arbitrary-call-audit (stdlib only).

1. Fixture expectations: every fixture carries `// EXPECT: Contract.fn[, ...]` or
   `// EXPECT: none`; the detector's findings must match exactly, the run must have no
   ERROR status, and every finding (line, snippet, call kind, why, spender_evidence,
   partial_constraints) must equal the reviewed golden file fixtures/expected_findings.json.
   Independently of the golden file, each finding's snippet must be the stripped source
   line at its reported line and that line must contain a call.
2. Behaviour checks: HIGH severity, --enforce exit codes, empty/unreadable/unparseable/
   non-UTF8/non-.sol inputs are errors (never a clean result), vendored directories
   (lib, node_modules, out, cache) are skipped by their path RELATIVE to the scan root,
   output order is deterministic.
3. Mutants: an always-silent and an always-fire copy of detect.py must FAIL the suite,
   and every `# DET:` determination is neutered one at a time in a copy; each neutered
   copy must turn the suite RED.  A GREEN neutered copy is an UNBOUND determination and
   fails the selftest.  Every `# DET:` tag in detect.py must be named by at least one
   mutant here, so a new determination cannot be added without a binding test.

Run `selftest.py --matrix` for one line per neutered copy, `selftest.py --regen-golden`
to rewrite expected_findings.json after an intentional change (then review the diff).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CHECK_ROOT = Path(__file__).resolve().parent
TOOL = CHECK_ROOT / "check.py"
FIX = CHECK_ROOT / "fixtures"
GOLDEN = FIX / "expected_findings.json"
MATRIX = "--matrix" in sys.argv
REGEN = "--regen-golden" in sys.argv

TOKEN_METHODS = ["balanceOf", "transfer", "safeTransfer", "transferFrom", "safeTransferFrom", "approve",
                 "safeApprove", "forceApprove", "allowance", "ownerOf", "totalSupply", "decimals",
                 "deposit", "withdraw"]
SKIP_PARTS = ["lib", "node_modules", "out", "cache"]


def run_tool(tool: Path, *args: str):
    try:
        return subprocess.run([sys.executable, str(tool), *args], capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess([str(tool)], 124, "", "Traceback: detector timed out")


def jrun(tool: Path, *args: str):
    """Run the tool; return (returncode, parsed JSON or None, stdout, stderr)."""
    p = run_tool(tool, *args)
    try:
        data = json.loads(p.stdout)
    except ValueError:
        data = None
    return p.returncode, data, p.stdout, p.stderr


# --------------------------------------------------------------------------- fixture expectations

def expected_sets():
    exp = {}
    for path in sorted(FIX.glob("*/*.sol")):
        m = re.search(r"^// EXPECT: (.*)$", path.read_text(), re.M)
        if not m:
            raise SystemExit(f"FAIL: fixture without EXPECT header: {path}")
        if path.name in exp:
            raise SystemExit(f"FAIL: duplicate fixture file name: {path.name}")
        v = m.group(1).strip()
        exp[path.name] = set() if v == "none" else {x.strip() for x in v.split(",")}
    return exp


def golden_view(f):
    return {k: v for k, v in f.items() if k != "file"}


def golden_from(data):
    out = {}
    for f in data["findings"]:
        rel = Path(f["file"]).resolve().relative_to(FIX.resolve()).as_posix()
        out.setdefault(rel, []).append(golden_view(f))
    return out


def fixture_failures(tool: Path):
    """Return (failures, crashed)."""
    rc, data, _, err = jrun(tool, str(FIX))
    if rc != 0 or data is None or "Traceback" in err:
        last = err.strip().splitlines()[-1:] or ["detector failed"]
        return ["detector crashed: " + last[0]], True
    fails = []
    errors = [s for s in data["statuses"] if s["severity"] == "ERROR"]
    if errors:
        fails.append("fixture scan reported ERROR status: " + errors[0]["status"] + " " + errors[0].get("path", ""))
    got = {}
    for f in data["findings"]:
        if f["rule_id"] != "AHC-001" or f["severity"] != "HIGH":
            return [f"unexpected rule/severity {f['rule_id']} {f['severity']}"], False
        got.setdefault(Path(f["file"]).name, set()).add(f"{f['contract']}.{f['function']}")
    for name, exp in expected_sets().items():
        g = got.get(name, set())
        if g != exp:
            fails.append(f"{name}: expected {sorted(exp) or 'none'}, got {sorted(g) or 'none'}")
    # report content, independent of the golden file
    for f in data["findings"]:
        lines = Path(f["file"]).read_text().split("\n")
        ln = f["line"]
        if not (1 <= ln <= len(lines)) or lines[ln - 1].strip() != f["snippet"] or not re.search(r"[cC]all", f["snippet"]):
            fails.append(f"{Path(f['file']).name}:{ln}: snippet/line does not point at the call: {f['snippet']!r}")
    # report content against the reviewed golden file
    golden = json.loads(GOLDEN.read_text())
    gv = golden_from(data)
    for rel in sorted(set(golden) | set(gv)):
        if golden.get(rel, []) != gv.get(rel, []):
            fails.append(f"{rel}: findings differ from expected_findings.json")
    return fails, False


# --------------------------------------------------------------------------- behaviour checks

def has_status(data, status):
    return data is not None and any(s["status"] == status for s in data["statuses"])


def behaviour_checks(tool: Path):
    """Return list of (label, ok)."""
    out = []
    router = FIX / "positive" / "Router.sol"
    clean = FIX / "negative" / "AllowlistWithSelectorAllowlist.sol"
    rc, _, _, _ = jrun(tool, "--enforce", str(router))
    out.append(("--enforce fails on Router.sol", rc == 1))
    rc, _, _, _ = jrun(tool, "--enforce", str(clean))
    out.append(("--enforce passes on AllowlistWithSelectorAllowlist.sol", rc == 0))
    _, rep, _, _ = jrun(tool, str(clean))
    out.append(("clean file reports NO_FINDINGS", has_status(rep, "NO_FINDINGS") and rep["summary"]["finding_count"] == 0))
    _, rep, _, _ = jrun(tool, str(router))
    out.append(("Router.sol reports exactly one HIGH AHC-001", rep is not None and rep["summary"]["high_count"] == 1 and rep["findings"][0]["rule_id"] == "AHC-001"))
    for name in ("Router.sol", "ApertureRouter.sol", "NftPositionManager.sol", "ApertureSingleCheck.sol"):
        _, r, _, _ = jrun(tool, str(FIX / "positive" / name))
        out.append((f"{name} (seeded positive) is HIGH", r is not None and r["summary"]["high_count"] >= 1))
    transfer_pattern_cases = (
        "TransferPatternSingleTokenCheck.exec",
        "TransferPatternLibraryPull.exec",
        "TransferPatternSenderAlias.exec",
        "TransferPatternPermit2.exec",
        "TransferPatternReassignedGuard.exec",
        "TransferPatternStringRevert.exec",
        "TransferPatternNestedRevert.exec",
        "TransferPatternHelperReturn.exec",
    )
    _, transfer_pattern, _, _ = jrun(tool, str(FIX / "positive" / "ApprovalHolderTransferPatterns.sol"))
    _, transfer_pattern_controls, _, _ = jrun(tool, str(FIX / "positive" / "ApprovalHolderTransferControls.sol"))
    transfer_pattern_got = ({f"{f['contract']}.{f['function']}" for f in transfer_pattern["findings"]} if transfer_pattern is not None else set())
    # A recognised target list still reports, marked as list-only; an unrecognised guard has no mark.
    controls_recognised = transfer_pattern_controls is not None and all(
        f.get("basis_detail") == "allowlist_with_caller_data" for f in transfer_pattern_controls["findings"])
    for expected in transfer_pattern_cases:
        out.append((f"{expected} fires and its matched control has its guard recognised", expected in transfer_pattern_got and controls_recognised))
    control_flow_pattern_cache = {}

    def control_flow_pattern_result(kind, name):
        key = (kind, name)
        if key not in control_flow_pattern_cache:
            _, report, _, _ = jrun(tool, str(FIX / kind / name))
            control_flow_pattern_cache[key] = report
        return control_flow_pattern_cache[key]

    def has_finding(kind, name, expected):
        report = control_flow_pattern_result(kind, name)
        return report is not None and expected in {f"{f['contract']}.{f['function']}" for f in report["findings"]}

    def guard_recognised(name):
        kind = "negative" if (FIX / "negative" / name).is_file() else "positive"
        report = control_flow_pattern_result(kind, name)
        return report is not None and all(
            f.get("basis_detail") == "allowlist_with_caller_data" for f in report["findings"])

    control_flow_pattern_cases = (
        ("token state call is not a registry", "N01_approve_in_require.sol", "R.zap", "S13_registry.sol"),
        ("unbraced outer if does not dominate", "N07_unbraced_outer_if.sol", "R.swap", "S16_ifallowed_then_call_else_revert.sol"),
        ("unbraced outer for does not dominate", "N08_unbraced_for_if.sol", "R.swap", "S08_loop_continue_guard.sol"),
        ("unbraced outer while does not dominate", "ApprovalHolderControlFlowPatterns.sol", "ControlFlowPatternWhileWrapped.exec", "S01_allowlist.sol"),
        ("alias reassignment invalidates guard", "N09_alias_guard_orig_reassigned.sol", "R.swap", "ApprovalHolderControlFlowControls.sol"),
        ("loop-carried reassignment invalidates guard", "N10_loop_carried_reassign.sol", "R.multi", "ApprovalHolderControlFlowControls.sol"),
        ("assembly reassignment invalidates guard", "N11_asm_reassign_after_guard.sol", "R.swap", "ApprovalHolderControlFlowControls.sol"),
        ("mutable selector storage is not fixed", "N06_mutable_selector_named.sol", "R.swap", "ApprovalHolderControlFlowControls.sol"),
        ("initialized mutable selector storage is not fixed", "ApprovalHolderControlFlowPatterns.sol", "ControlFlowPatternMutableInitializedSelectors.exec", "ApprovalHolderControlFlowControls.sol"),
        ("signature strings use real selectors", "N05_typo_signature_denylist.sol", "R.swap", "N05c_control_correct_sig_SAFE.sol"),
        ("Permit2 selector is required", "N03_permit2_allowance_denylist.sol", "R.swap", "ApprovalHolderControlFlowControls.sol"),
        ("ERC1155 selector is required", "N04_erc1155_denylist.sol", "R.deposit", "ApprovalHolderControlFlowControls.sol"),
        ("same-arity overloads are type-resolved", "N17_overload_noop_resolved.sol", "R.swap", "ApprovalHolderControlFlowControls.sol"),
        ("TransferHelper marks token use", "N18_tokenOut_via_TransferHelper.sol", "R.swap", "ApprovalHolderControlFlowControls.sol"),
        ("assembly caller pull matches Solidity", "ApprovalHolderControlFlowPatterns.sol", "ControlFlowPatternAsmVictimPull.exec", "S05_inline_asm_pull_from_sender.sol"),
        ("caller guard reaches internal call", "N15c_control_member.sol", "R.execCall", "S04_guard_in_entry_call_in_helper.sol"),
        ("loop continue guard clears", "ApprovalHolderControlFlowPatterns.sol", "ControlFlowPatternLoopUnguarded.exec", "S08_loop_continue_guard.sol"),
        ("assembly revert clears", "ApprovalHolderControlFlowPatterns.sol", "ControlFlowPatternConditionalAsm.exec", "S09_asm_revert_guard.sol"),
        ("require false clears", "ApprovalHolderControlFlowPatterns.sol", "ControlFlowPatternConditionalFalse.exec", "S14_require_false_in_then.sol"),
        ("modifier bodies are analysed", "N14_modifier_hook_call.sol", "R.withHook", "ApprovalHolderControlFlowControls.sol"),
        ("free functions are analysed", "N15_free_function_call.sol", "R.execCall", "ApprovalHolderControlFlowControls.sol"),
        ("delegatecall is matched", "N16_delegatecall.sol", "R.swap", "ApprovalHolderControlFlowControls.sol"),
        ("struct-member payer is evidence", "N12_struct_member_from.sol", "LOP.fill", "NoApprovalEvidence.sol"),
        ("decoded payer is evidence", "N13_decoded_from.sol", "R.swap", "NoApprovalEvidence.sol"),
        ("caller-writable allowlist does not clear", "N23_allowlist_self_service.sol", "R.swap", "S01_allowlist.sol"),
        ("mutable stored target does not clear", "N24_eq_state_settable_by_anyone.sol", "R.swap", "S03_immutable_target_eq.sol"),
        ("msg.sender callback stays silent", "N14c_control_in_body.sol", "R.swap", "S06_msgsender_callback.sol"),
    )
    for case_name, pos_name, expected, neg_name in control_flow_pattern_cases:
        out.append((f"{case_name}: positive fires and matched control has its guard recognised",
                    has_finding("positive", pos_name, expected) and guard_recognised(neg_name)))
    rc, rep, so, _ = jrun(tool, "--enforce", str(CHECK_ROOT / "no-such-dir"))
    out.append(("missing path is an ERROR status and --enforce fails", rc == 1 and '"PATH_UNREADABLE"' in so))
    with tempfile.TemporaryDirectory() as d:
        rc, rep, so, _ = jrun(tool, "--enforce", d)
        out.append(("empty directory is NO_SOLIDITY_SOURCES, not clean", rc == 1 and '"NO_SOLIDITY_SOURCES"' in so))
    with tempfile.TemporaryDirectory() as d:
        mixed = Path(d)
        shutil.copy(router, mixed / "Positive.sol")
        (mixed / "Broken.sol").write_text(
            "pragma solidity ^0.8.24; contract Broken {\n", encoding="utf-8"
        )
        _, rep, _, _ = jrun(tool, d)
        out.append((
            "findings outrank per-file errors",
            rep is not None
            and rep["status"] == "review"
            and bool(rep["findings"])
            and rep["summary"]["error_count"] >= 1,
        ))
    _, rep, so, _ = jrun(tool)
    out.append(("no input paths is NO_INPUT_PATHS error", '"NO_INPUT_PATHS"' in so))
    p = run_tool(tool, "--human", str(router))
    out.append(("--human output names the rule", "AHC-001" in p.stdout))
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "Deploy.s.sol").mkdir()
        (Path(d) / "Deploy.s.sol" / "run-latest.json").write_text("{}")
        shutil.copy(clean, Path(d) / "Clean.sol")
        _, rep, _, _ = jrun(tool, d)
        out.append(("a directory named *.s.sol (foundry broadcast) is not read as a source file",
                    rep is not None and rep["summary"]["error_count"] == 0 and rep["summary"]["files_scanned"] == 1))
    # vendored directories are skipped, each of lib / node_modules / out / cache on its own
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for part in SKIP_PARTS:
            (root / part).mkdir()
            shutil.copy(router, root / part / "Vendored.sol")
        (root / "src" / "deep" / "lib").mkdir(parents=True)
        shutil.copy(router, root / "src" / "deep" / "lib" / "Vendored.sol")
        shutil.copy(clean, root / "src" / "Clean.sol")
        _, rep, _, _ = jrun(tool, d)
        out.append(("lib/ node_modules/ out/ cache/ directories (also nested) are skipped",
                    rep is not None and rep["summary"]["files_scanned"] == 1 and rep["summary"]["finding_count"] == 0))
        for part in SKIP_PARTS:
            only = root.parent / (root.name + "_" + part)
            only.mkdir()
            try:
                (only / part).mkdir()
                shutil.copy(router, only / part / "Vendored.sol")
                shutil.copy(clean, only / "Clean.sol")
                _, rep, _, _ = jrun(tool, str(only))
                out.append((f"the {part}/ directory alone is skipped",
                            rep is not None and rep["summary"]["files_scanned"] == 1 and rep["summary"]["finding_count"] == 0))
            finally:
                shutil.rmtree(only, ignore_errors=True)
    # the skip applies to the path below the scan root: a project that lives under lib/out is still scanned
    with tempfile.TemporaryDirectory() as d:
        proj = Path(d) / "lib" / "out" / "cache" / "node_modules" / "proj"
        proj.mkdir(parents=True)
        shutil.copy(router, proj / "Router.sol")
        _, rep, _, _ = jrun(tool, str(proj))
        out.append(("a scan root that itself sits under lib/out/cache/node_modules is still scanned",
                    rep is not None and rep["summary"]["files_scanned"] == 1 and rep["summary"]["finding_count"] == 1))
    # unparseable file
    with tempfile.TemporaryDirectory() as d:
        broken = Path(d) / "Broken.sol"
        broken.write_text("contract Broken { function f( { }\n")
        rc, rep, _, _ = jrun(tool, "--enforce", str(broken))
        out.append(("unbalanced brackets are an UNPARSEABLE ERROR and --enforce fails",
                    rc == 1 and has_status(rep, "UNPARSEABLE") and rep["status"] == "error" and rep["summary"]["error_count"] == 1))
        shutil.copy(clean, Path(d) / "Clean.sol")
        _, rep, _, _ = jrun(tool, d)
        out.append(("a broken file next to a clean one never yields NO_FINDINGS",
                    rep is not None and not has_status(rep, "NO_FINDINGS") and has_status(rep, "UNPARSEABLE")
                    and rep["summary"]["files_scanned"] == 2))
    # non-.sol and non-UTF8 inputs
    with tempfile.TemporaryDirectory() as d:
        txt = Path(d) / "notes.txt"
        txt.write_text("contract X {}")
        rc, rep, _, _ = jrun(tool, "--enforce", str(txt))
        out.append(("a non-.sol file is an ERROR and is not scanned",
                    rc == 1 and rep is not None and rep["summary"]["files_scanned"] == 0 and rep["summary"]["error_count"] == 1
                    and not has_status(rep, "FILES_SCANNED")))
        bad = Path(d) / "Bad.sol"
        bad.write_bytes(b"\xff\xfe\x00 contract Bad {}")
        rc, rep, _, err = jrun(tool, "--enforce", str(bad))
        out.append(("a non-UTF8 .sol file is an ERROR, not a crash",
                    rc == 1 and rep is not None and rep["summary"]["error_count"] == 1 and "Traceback" not in err
                    and has_status(rep, "PATH_UNREADABLE")))
    # structures the parser cannot place are UNPARSEABLE, never silently skipped
    with tempfile.TemporaryDirectory() as d:
        for name, text in (
            ("ExtraCloser.sol", "contract C { } }\n"),
            ("MismatchedCloser.sol", "contract C { function f(] ) {} }\n"),
            ("MappingWithoutParens.sol", "contract C { mapping x; }\n"),
            ("MappingWithoutName.sol", "contract C { mapping(address => bool) ; }\n"),
        ):
            f = Path(d) / name
            f.write_text(text)
            rc, rep, _, err = jrun(tool, "--enforce", str(f))
            out.append((f"{name} is an UNPARSEABLE ERROR", rc == 1 and has_status(rep, "UNPARSEABLE") and "Traceback" not in err))
        cyc = Path(d) / "Cyclic.sol"
        cyc.write_text("contract A is B { }\ncontract B is A { }\n")
        rc, rep, _, err = jrun(tool, str(cyc))
        out.append(("cyclic inheritance terminates", rc == 0 and rep is not None and "Traceback" not in err))
    # status lines and the human report
    _, rep, _, _ = jrun(tool, str(router))
    out.append(("a scan with findings reports FILES_SCANNED and FINDINGS_REPORTED", has_status(rep, "FILES_SCANNED") and has_status(rep, "FINDINGS_REPORTED")))
    _, rep, _, _ = jrun(tool, str(clean))
    out.append(("a clean scan reports FILES_SCANNED and no FINDINGS_REPORTED", has_status(rep, "FILES_SCANNED") and not has_status(rep, "FINDINGS_REPORTED")))
    p = run_tool(tool, "--human", str(clean))
    out.append(("--human on a clean file says `findings: none`", "findings: none" in p.stdout and "AHC-001" not in p.stdout))
    p = run_tool(tool, "--human", str(router))
    out.append(("--human on a vulnerable file lists the finding", "findings:\n" in p.stdout and "findings: none" not in p.stdout))
    # output shape: canonical JSON, FILES_SCANNED first even when an earlier input failed
    _, rep, so, _ = jrun(tool, str(clean))
    out.append(("JSON output is canonical (sorted keys, indent 2)", rep is not None and so == json.dumps(rep, indent=2, sort_keys=True) + "\n"))
    _, rep, _, _ = jrun(tool, str(CHECK_ROOT / "no-such-dir"), str(clean))
    out.append(("FILES_SCANNED is listed before the error of an earlier failed input",
                rep is not None and rep["statuses"][0]["status"] == "FILES_SCANNED" and rep["statuses"][1]["status"] == "PATH_UNREADABLE"))
    # deterministic order and de-duplicated inputs
    with tempfile.TemporaryDirectory() as d:
        for name in ("z.sol", "a.sol", "m.sol"):
            shutil.copy(router, Path(d) / name)
        rc, rep, _, _ = jrun(tool, str(Path(d) / "z.sol"), str(Path(d) / "a.sol"), str(Path(d) / "a.sol"), str(Path(d) / "m.sol"))
        names = [Path(f["file"]).name for f in rep["findings"]] if rep else []
        out.append(("inputs are scanned sorted by path and each file once",
                    names == ["a.sol", "m.sol", "z.sol"] and rep is not None and rep["summary"]["files_scanned"] == 3))
    return out


def regen_golden():
    rc, data, _, err = jrun(TOOL, str(FIX))
    if rc != 0 or data is None:
        raise SystemExit("cannot regenerate golden: " + err)
    GOLDEN.write_text(json.dumps(golden_from(data), indent=1, sort_keys=True) + "\n")
    print(f"wrote {GOLDEN} ({sum(len(v) for v in golden_from(data).values())} findings)")


# --------------------------------------------------------------------------- mutation helpers

TAGS_USED: set = set()


def _find_line(text: str, tag: str):
    lines = text.split("\n")
    idx = [i for i, line in enumerate(lines) if line.rstrip().endswith("# DET:" + tag)]
    if len(idx) != 1:
        raise SystemExit(f"FAIL: DET tag {tag!r} found on {len(idx)} lines (need exactly 1)")
    return lines, idx[0]


def cond(tag: str, value: str = "False"):
    """Replace the condition of the `if/elif/while` line carrying DET:tag."""
    TAGS_USED.add(tag)

    def fn(text):
        lines, i = _find_line(text, tag)
        m = re.match(r"^(\s*)(if|elif|while)\s+(.*):(\s+# DET:" + re.escape(tag) + r")$", lines[i].rstrip())
        if not m:
            raise SystemExit(f"FAIL: DET tag {tag!r} is not on an if/elif/while line: {lines[i]!r}")
        lines[i] = f"{m.group(1)}{m.group(2)} {value}:{m.group(4)}"
        return "\n".join(lines)
    return fn


def sub(tag: str, old: str, new: str):
    """Replace `old` by `new` inside the single line carrying DET:tag."""
    TAGS_USED.add(tag)

    def fn(text):
        lines, i = _find_line(text, tag)
        if lines[i].count(old) != 1:
            raise SystemExit(f"FAIL: anchor {old!r} occurs {lines[i].count(old)}x on the DET:{tag} line: {lines[i]!r}")
        lines[i] = lines[i].replace(old, new)
        return "\n".join(lines)
    return fn


def setline(tag: str, code: str):
    """Replace the code on the DET:tag line (indentation and tag kept)."""
    TAGS_USED.add(tag)

    def fn(text):
        lines, i = _find_line(text, tag)
        indent = re.match(r"\s*", lines[i]).group(0)
        lines[i] = f"{indent}{code}  # DET:{tag}"
        return "\n".join(lines)
    return fn


def exact(old, new):
    def fn(text):
        if text.count(old) != 1:
            raise SystemExit(f"FAIL: mutation anchor not unique ({text.count(old)}x): {old!r}")
        return text.replace(old, new)
    return fn


def method_mut(m):
    def fn(text):
        a = text.index("TOKEN_METHOD_LIST = [")
        b = text.index("]", a)
        block = text[a:b]
        if f'"{m}"' not in block:
            raise SystemExit(f"FAIL: method anchor missing {m}")
        return text[:a] + block.replace(f'"{m}"', f'"__{m}__"') + text[b:]
    return fn


def rx(old, new):
    """Like exact(), for regex source text."""
    return exact(old, new)


MUTANTS = [
    ("always_silent: no finding is ever reported", exact("for fd in analyze_contract(unit, c):", "for fd in []:")),
    ("always_fire: nothing is ever cleared", cond("cleared_skip")),
    # ---- text helpers
    ("number_literal", cond("number_literal")),
    ("member_exclusion", cond("member_exclusion")),
    ("index_exclusion", sub("index_exclusion", "ident in names and depth == 0", "ident in names")),
    ("bracket_open", setline("bracket_open", "pass")),
    ("bracket_close", setline("bracket_close", "pass")),
    ("msg_data_source", sub("msg_data_source", " or bool(MSGDATA_RE.search(expr))", "")),
    # ---- masking / parsing
    ("mask: // comments", cond("mask_line_comment")),
    ("mask: /* */ comments", cond("mask_block_comment")),
    ("mask: strings", cond("mask_string")),
    ("mask: single-quoted strings", sub("mask_string", 'c in "\\"\'"', 'c in "\\""')),
    ("mask: escaped quote inside a string", exact('if raw[j] == "\\\\":', "if False:")),
    ("mask: string contents", exact('masked = list(seg) if signature else [ch if ch.isspace() else "_" for ch in seg]', "masked = list(seg)")),
    ("mask_signature_literal", setline("mask_signature_literal", "signature = False")),
    ("default_visibility", sub("default_visibility", '("internal" if kind == "modifier" else "public")', '"internal"')),
    ("state_var_after_block", sub("state_var_after_block", "seg = i", "pass")),
    ("state_var_declaration (events/errors are not state)", cond("state_var_declaration", "True"), True),
    ("fixed_selector_storage: immutable is fixed", sub("fixed_selector_storage", ' or "immutable" in m.group("attrs")', "")),
    ("param_named", cond("param_named")),
    ("param_named: unnamed `address payable`", sub("param_named", ' and toks[-1] != "payable"', "")),
    ("param_named: single token is a type", cond("param_named", "True")),
    ("modifier_without_parens", cond("modifier_without_parens"), True),
    ("header_skip_parens", cond("header_skip_parens")),
    ("header_declaration_only", cond("header_declaration_only")),
    ("modifier_use_whitespace", cond("modifier_use_whitespace")),
    ("inheritance_cycle_guard", cond("inheritance_cycle_guard")),
    ("assign_condition_prefix", cond("assign_condition_prefix")),
    ("assign_empty_tuple_slot", cond("assign_empty_tuple_slot"), True),
    ("unparseable_detect", cond("unparseable_detect")),
    ("report_line", sub("report_line", "bisect_right(unit.line_starts, pos)", "bisect_right(unit.line_starts, pos) + 1")),
    ("declared_token_type", sub("declared_token_type", "if re.search(", "if False and re.search(")),
    ("modifier_bodies_are_code", setline("modifier_bodies_are_code", "pass")),
    ("file_free_functions", setline("file_free_functions", "pass")),
    ("free_functions_in_scope", setline("free_functions_in_scope", "for f in []:")),
    ("inheritance", cond("inheritance")),
    ("modifier_override_order", sub("modifier_override_order", "modifiers.setdefault(f.name, f)", "modifiers[f.name] = f")),
    ("override_key_types: key by arity only", sub("override_key_types", "tuple(squash(t) for t, _ in f.params)", "len(f.params)")),
    ("override_key_types: key by name only", sub("override_key_types", "(f.name, tuple(squash(t) for t, _ in f.params))", "(f.name,)")),
    ("override_dedupe", cond("override_dedupe")),
    ("chain_text: base contracts", sub("chain_text", "for x in chain)", "for x in chain[:1])")),
    ("const_selector_only", sub("const_selector_only", "if v.is_const and v.init}", "if v.init}")),
    ("assign_else_prefix", cond("assign_else_prefix")),
    ("assign_tuple", sub("assign_tuple", 'split_args(lhs[1:-1]) if lhs.startswith("(") and lhs.endswith(")") else [lhs]', "[lhs]")),
    ("assign_member_root", sub("assign_member_root", 'toks[0] if "." in flat else toks[-1]', "toks[-1]")),
    ("assembly_assignments", setline("assembly_assignments", "pass")),
    # ---- evidence
    ("evidence_required", cond("evidence_required")),
    ("pull_msg_sender", cond("pull_msg_sender")),
    ("pull_msg_sender: _msgSender() spelling", exact('SENDERS = {"msg.sender", "_msgSender()"}', 'SENDERS = {"msg.sender"}')),
    ("pull_sender_alias", cond("pull_sender_alias")),
    ("sender_alias: locals holding msg.sender", cond("sender_alias")),
    ("pull_from_param", cond("pull_from_param")),
    ("pull_from_tainted_value", cond("pull_from_tainted_value")),
    ("pull_norm_cast: address(msg.sender)", sub("pull_norm_cast", "norm_text(args[k])", "squash(args[k])")),
    ("pull_library_arg_index", cond("pull_library_arg_index")),
    ("pull_library_arg_index: needs 4 arguments", sub("pull_library_arg_index", "len(args) >= 4 and ", "")),
    ("pull_helper_arg_index", cond("pull_helper_arg_index")),
    ("pull_permit2", cond("pull_permit2")),
    ("pull_permit2: compact form owner is argument 1", sub("pull_permit2_short_index", "2 if len(args) >= 4 else 1", "2")),
    ("pull regex: permitWitnessTransferFrom", exact("(permitWitnessTransferFrom|permitTransferFrom|safeTransferFrom|transferFrom)", "(permitTransferFrom|safeTransferFrom|transferFrom)")),
    ("pull regex: permitTransferFrom", exact("(permitWitnessTransferFrom|permitTransferFrom|safeTransferFrom|transferFrom)", "(permitWitnessTransferFrom|safeTransferFrom|transferFrom)")),
    ("pull regex: safeTransferFrom", exact("(permitWitnessTransferFrom|permitTransferFrom|safeTransferFrom|transferFrom)", "(permitWitnessTransferFrom|permitTransferFrom|transferFrom)")),
    ("pull regex: transferFrom", exact("(permitWitnessTransferFrom|permitTransferFrom|safeTransferFrom|transferFrom)", "(permitWitnessTransferFrom|permitTransferFrom|safeTransferFrom)")),
    ("library_receiver_not_variable", sub("library_receiver_not_variable", " or r in known", "")),
    ("library_declared", cond("library_declared")),
    ("library_uppercase", setline("library_uppercase", "return False")),
    ("doc_scope_chain", sub("doc_scope_chain", "for x in mem.chain]", "for x in mem.chain[:1]]")),
    ("doc_evidence: regex never matches", sub("doc_evidence", "and DOC_EVIDENCE_RE.search(text):", "and False:")),
    ("doc_evidence: comment scope", sub("doc_evidence", "any(a <= pos <= b for a, b in spans) and", "True and")),
    ("doc_evidence: 'allowance spender'", exact(r'r"allowance\s+spender"', 'r"(?!)"')),
    ("doc_evidence: 'spender of'", exact(r'r"|spender\s+of"', 'r"|(?!)"')),
    ("doc_evidence: 'standing approvals'", exact(r'r"|standing\s+approvals?"', 'r"|(?!)"')),
    ("doc_evidence: 'users approve'", exact(r'r"|users\s+approve"', 'r"|(?!)"')),
    ("doc_evidence: approve without d", exact(r'r"|approved?\s+(?:this|the)', r'r"|approved\s+(?:this|the)')),
    ("doc_evidence: approved with d", exact(r'r"|approved?\s+(?:this|the)', r'r"|approve\s+(?:this|the)')),
    ("doc_evidence: 'this'", exact(r"(?:this|the)\s+(?:router|contract|zap|aggregator)", r"(?:the)\s+(?:router|contract|zap|aggregator)")),
    ("doc_evidence: 'the'", exact(r"(?:this|the)\s+(?:router|contract|zap|aggregator)", r"(?:this)\s+(?:router|contract|zap|aggregator)")),
    ("doc_evidence: 'router'", exact(r"(?:router|contract|zap|aggregator)", r"(?:contract|zap|aggregator)")),
    ("doc_evidence: 'contract'", exact(r"(?:router|contract|zap|aggregator)", r"(?:router|zap|aggregator)")),
    ("doc_evidence: 'zap'", exact(r"(?:router|contract|zap|aggregator)", r"(?:router|contract|aggregator)")),
    ("doc_evidence: 'aggregator'", exact(r"(?:router|contract|zap|aggregator)", r"(?:router|contract|zap)")),
    # ---- taint sources / propagation
    ("head_param_bytes", cond("head_param_bytes")),
    ("head_param_array", cond("head_param_array")),
    ("head_param_struct", cond("head_param_struct")),
    ("head_param_struct: lowercase types would count", sub("head_param_struct", "base[:1].isupper()", "base[:1].isalpha()")),
    ("entry_only_taint", sub("entry_only_taint", "initial_taint(f) if id(f) in entry else (set(), set())", "initial_taint(f)")),
    ("propagate_assign", cond("propagate_assign")),
    ("propagate_assign_head", cond("propagate_assign_head")),
    ("propagate_asm (target local)", cond("propagate_asm")),
    ("propagate_asm_head (pointer local)", cond("propagate_asm_head")),
    ("propagate_call_args", cond("propagate_call_args")),
    ("propagate_call_head", cond("propagate_call_head")),
    ("call_arity", setline("call_arity", "for g in []:")),
    ("modifier_taint_edges", setline("modifier_taint_edges", "for mname, margs in []:")),
    ("PROPAGATE_PASSES: one pass", exact("PROPAGATE_PASSES = 32", "PROPAGATE_PASSES = 1")),
    ("ANALYSIS_PASSES: one pass", exact("ANALYSIS_PASSES = 32", "ANALYSIS_PASSES = 1")),
    # ---- head / selector classification
    ("head_first_arg", sub("head_first_arg", "tainted(args[0], T)", "any(tainted(a, T) for a in args)")),
    ("fixed_head_encode", cond("fixed_head_encode")),
    ("head_ident", sub("head_ident", "tainted(e, H)", "tainted(e, T)")),
    ("encode form: encodeWithSelector", exact("WithSelector|WithSignature|Packed|Call", "(?!)|WithSignature|Packed|Call")),
    ("encode form: encodeWithSignature", exact("WithSelector|WithSignature|Packed|Call", "WithSelector|(?!)|Packed|Call")),
    ("encode form: encodePacked", exact("WithSelector|WithSignature|Packed|Call", "WithSelector|WithSignature|(?!)|Call")),
    ("encode form: encodeCall", exact("WithSelector|WithSignature|Packed|Call", "WithSelector|WithSignature|Packed|(?!)")),
    ("encode form: bytes.concat", exact(r"|bytes\s*\.\s*concat)\s*\(", r"|(?!))\s*\(")),
    ("encode form: plain abi.encode", exact(r'm2 = re.match(r"abi\s*\.\s*encode\s*\(", e)', r'm2 = re.match(r"(?!)", e)')),
    ("head_items_plain_encode", sub("head_items_plain_encode", 'form[0] == "encode" or ', "")),
    ("drain_encodecall_tuple", cond("drain_encodecall_tuple")),
    ("drain_arg_taint: from/spender may be fixed", setline("drain_arg_taint", "return True")),
    ("target_taint", setline("target_taint", "tgt_t = False")),
    ("sender_callback_target", cond("sender_callback_target")),
    ("target_with_drain_selector", sub("target_with_drain_selector", "elif tgt_t and ", "elif False and ")),
    ("target_with_drain_selector: drain_arg_tainted part", sub("target_with_drain_selector", " and drain_arg_tainted(site.data, ft.T)", "")),
    ("drain selector transferFrom", exact('    "transferFrom": {"23b872dd"},', '    "transferFrom": set(),')),
    ("drain selector approve", exact('    "approve": {"095ea7b3"},', '    "approve": set(),')),
    ("drain selector safeTransferFrom 721", exact('    "safeTransferFrom": {"42842e0e", "b88d4fde"},', '    "safeTransferFrom": set(),')),
    ("drain selector Permit2 transferFrom", exact('    "permit2TransferFrom": {"36c78516"},', '    "permit2TransferFrom": set(),')),
    ("drain selector safeTransferFrom 1155", exact('    "safeTransferFrom1155": {"f242432a"},', '    "safeTransferFrom1155": set(),')),
    ("signature_selector_hash", setline("signature_selector_hash", "pass")),
    ("selector_byte_match", setline("selector_byte_match", "return set()")),
    ("selector_constants", cond("selector_constants")),
    ("fixed_selector_constant", cond("fixed_selector_constant")),
    ("fixed_selector_hex", cond("fixed_selector_hex")),
    ("fixed_selector_member", cond("fixed_selector_member")),
    ("fixed_selector_keccak", setline("fixed_selector_keccak", "return False")),
    # ---- call-site discovery
    ("site_delegatecall", sub("site_delegatecall", "call|delegatecall", "call")),
    ("site_dot_call", setline("site_dot_call", "for m in []:")),
    ("site_call_value_block", cond("site_call_value_block")),
    ("site_call_legacy_options", cond("site_call_legacy_options"), True),
    ("site_whitespace_after_options", cond("site_whitespace_after_options"), True),
    ("recv_whitespace_before_dot", cond("recv_whitespace_before_dot")),
    ("recv_whitespace_before_group", cond("recv_whitespace_before_group")),
    ("recv_chained_groups", cond("recv_chained_groups")),
    ("recv_group_prefix", cond("recv_group_prefix")),
    ("recv_identifier", cond("recv_identifier")),
    ("recv_member_chain", cond("recv_member_chain")),
    ("receiver_member_call", cond("receiver_member_call")),
    ("pull_too_few_arguments", cond("pull_too_few_arguments"), True),
    ("site_library_form", cond("site_library_form")),
    ("site_using_for", cond("site_using_for")),
    ("site_assembly", setline("site_assembly", "for o, c in []:")),
    ("asm_empty_insize: 0x0", sub("asm_empty_insize", '{"0", "0x0"}', '{"0"}')),
    ("asm_empty_insize: 0", sub("asm_empty_insize", '{"0", "0x0"}', '{"0x0"}')),
    ("asm_empty_input", cond("asm_empty_input")),
    ("asm_head_uses_head", sub("asm_head_uses_head", "ft.H", "ft.T")),
    ("assembly_sender_pull", setline("assembly_sender_pull", "return False")),
    # ---- guard engine
    ("cond_strip_outer", sub("cond_strip_outer", "strip_outer(c)", "c.strip()")),
    ("logic_not", sub("logic_not", "not truth", "truth")),
    ("logic: always union (OR treated as AND)", cond("logic_union", "True")),
    ("logic: always intersect (AND treated as OR)", cond("logic_union", "False")),
    ("logic_intersect", sub("logic_intersect", "frozenset.intersection(*sets)", "frozenset().union(*sets)")),
    ("no_default_clear (any unrecognised guard clears)", sub("no_default_clear", "return frozenset(out)", 'return frozenset(out) | frozenset({"allow"})')),
    ("allow_mapping", setline("allow_mapping", "for name in []:")),
    ("allow_mapping suffix ==true", exact("(?:==true|!=0|>0|!=false)?", "(?:!=0|>0|!=false)?")),
    ("allow_mapping suffix !=0", exact("(?:==true|!=0|>0|!=false)?", "(?:==true|>0|!=false)?")),
    ("allow_mapping suffix >0", exact("(?:==true|!=0|>0|!=false)?", "(?:==true|!=0|!=false)?")),
    ("allow_mapping suffix !=false", exact("(?:==true|!=0|>0|!=false)?", "(?:==true|!=0|>0)?")),
    ("allow_mapping nested index", exact(r"{re.escape(name)}(?:\[[^\[\]]*\])*\[{tfe}\]", r"{re.escape(name)}\[{tfe}\]")),
    ("caller_writable_allowlist", setline("caller_writable_allowlist", "return False")),
    ("allow_registry_call", setline("allow_registry_call", "for name in []:")),
    ("allow_registry_call: leading arguments", exact(r"\((?:[^()]*,)?{tfe}(?:,[^()]*)?\)", r"\({tfe}(?:,[^()]*)?\)")),
    ("allow_registry_call: trailing arguments", exact(r"\((?:[^()]*,)?{tfe}(?:,[^()]*)?\)", r"\((?:[^()]*,)?{tfe}\)")),
    ("registry_excludes_tokens", cond("registry_excludes_tokens")),
    ("registry_method_shape", cond("registry_method_shape")),
    ("allow_eq_state", cond("allow_eq_state")),
    ("allow_eq_state polarity", sub("allow_eq_state", " and eq_positive", "")),
    ("helper_token_translate", sub("helper_token_translate", "ctx.tokmap.get(b, b)", "b")),
    ("token_check", cond("token_check")),
    ("token_check polarity", exact('                    if not eq_positive:\n                        out.add("tok:" + bb)', '                    if True:\n                        out.add("tok:" + bb)')),
    ("token_check_name", sub("token_check_name", '"tok:" + bb', '"tok:*"')),
    ("tokenish: cast usage", exact('re.search(rf"\\b{ctx.ttype}\\s*\\(\\s*{xe}\\b", t)', "False")),
    ("tokenish: method usage", exact('re.search(rf"\\b{xe}\\s*\\.\\s*(?:{TOKEN_METHODS})\\s*\\(", t)', "False")),
    ("tokenish: declared token type", exact('re.search(rf"\\b{ctx.ttype}\\s+(?:(?:public|private|internal|immutable|constant|memory|calldata|storage)\\s+)*{xe}\\b", t)', "False")),
    ("tokenish_library_first_arg", sub("tokenish_library_first_arg", "or re.search", "or False and re.search")),
    ("TOKEN_TYPE_BASE: only IERC20", exact('TOKEN_TYPE_BASE = r"IERC\\d+\\w*"', 'TOKEN_TYPE_BASE = r"IERC20\\w*"')),
    ("selector_denylist", cond("selector_denylist")),
    ("selector_denylist polarity", cond("selector_denylist", "True")),
    ("selector_allowlist", cond("selector_allowlist")),
    ("selector_allowlist: drain selectors excluded", sub("selector_allowlist", " and not sel_items(b, ctx.consts) & DRAIN_ITEMS", "")),
    ("comparison orientation (rhs == target)", exact("for a, b in ((lhs, rhs), (rhs, lhs)):", "for a, b in ((lhs, rhs),):")),
    ("selector_slice_forms: bytes4(data)", sub("selector_slice_forms", 'f"bytes4({d})", ', "")),
    ("selector_slice_forms: bytes4(data[:4])", sub("selector_slice_forms", 'f"bytes4({d}[:4])", ', "")),
    ("selector_slice_forms: bytes4(data[0:4])", sub("selector_slice_forms", ', f"bytes4({d}[0:4])"', "")),
    ("selector_local_var", cond("selector_local_var")),
    ("sel_head_via_local", cond("sel_head_via_local")),
    ("sel_head_direct", cond("sel_head_direct")),
    ("data_alias_closure", setline("data_alias_closure", "DF = {norm_text(site.data)} if site.data else set()")),
    ("clear_allow", sub("clear_allow", "allow_clears", "False")),
    ("allow_needs_fixed_data: a target list clears caller data", sub("allow_needs_fixed_data", " and not caller_data", "")),
    ("eq_state_pins_target", sub("eq_state_pins_target", 'out.add("pinned")', "pass")),
    ("asm_every_block", sub("asm_every_block", '" ; ".join(blocks)', 'blocks[-1]')),
    ("asm_named_literal", sub("asm_named_literal", "literals.get(expr.strip(), expr)", "expr")),
    ("asm_buffer_alias", cond("asm_buffer_alias")),
    ("asm_loaded_value", cond("asm_loaded_value")),
    ("asm_mstore_tainted_value: any mstore counts", cond("asm_mstore_tainted_value")),
    ("asm_free_pointer_slot", cond("asm_free_pointer_slot")),
    ("asm_write_to_buffer", cond("asm_write_to_buffer")),
    ("asm_write_below_read_end", sub("asm_write_below_read_end", "size is None or dest < start + size", "True")),
    ("asm_write_above_read_start", sub("asm_write_above_read_start", "width is None or dest + width > start", "True")),
    ("asm_mcopy is a buffer write", exact("(calldatacopy|mcopy|mstore8|mstore)", "(calldatacopy|mstore8|mstore)")),
    ("selector_map_allowlist", setline("selector_map_allowlist", "for name in []:")),
    ("selector_map_caller_writable", cond("selector_map_caller_writable")),
    ("clear_list_with_selector_map", sub("clear_list_with_selector_map", '("allow" in covered and "selmap" in covered)', "False")),
    ("clear_list_with_selector_map: selector map alone clears", sub("clear_list_with_selector_map", '"allow" in covered and ', "")),
    ("delegatecall_list_why", cond("delegatecall_list_why")),
    ("asm_body_is_caller_data", sub("asm_body_is_caller_data", "expr_has(site.data, ft.T)", "dat_h")),
    ("drain_args_are_caller_data", sub("drain_args_are_caller_data", "caller_data = True", "pass")),
    ("asm_buffer_write_is_caller_data", cond("asm_buffer_write_is_caller_data")),
    ("clear_selector_allow", sub("clear_selector_allow", '"selallow" in covered', "False")),
    ("clear_token", sub("clear_token", "token_cover_complete(mem, f, ft, tok_cov)", "False")),
    ("clear_selector_denylist", sub("clear_selector_denylist", "required_sel <= sel_cov", "False")),
    ("required ERC20 approve selector", sub("required_erc20_selectors", ', "approve"', "")),
    ("required NFT safeTransferFrom selector", sub("required_nft_selector", '({"safeTransferFrom"} if nft else set())', "set()")),
    ("required ERC1155 safeTransferFrom selector", sub("required_erc1155_selector", '({"safeTransferFrom1155"} if erc1155 else set())', "set()")),
    ("required Permit2 transferFrom selector", sub("required_permit2_selector", '({"permit2TransferFrom"} if permit2 else set())', "set()")),
    ("nft_flavor", setline("nft_flavor", "nft = False")),
    ("nft_flavor: IERC721 type", exact(r'NFT_RE = re.compile(r"\b(?:IERC721\w*|ownerOf)\b")', r'NFT_RE = re.compile(r"\b(?:ownerOf)\b")')),
    ("nft_flavor: ownerOf", exact(r'NFT_RE = re.compile(r"\b(?:IERC721\w*|ownerOf)\b")', r'NFT_RE = re.compile(r"\b(?:IERC721\w*)\b")')),
    # ---- token coverage
    ("tokens_in_use_params", setline("tokens_in_use_params", "names = set()")),
    ("tokens_in_use_state", setline("tokens_in_use_state", "names |= set()")),
    ("tokens_in_use_locals", setline("tokens_in_use_locals", "names |= set()")),
    ("token_all_in_use: one check clears", cond("token_all_in_use")),
    ("token_all_in_use: aliases ignored", sub("token_all_in_use", "not (alias_closure({tok}, ft.amap) & tok_cov)", "tok not in tok_cov")),
    # ---- guard placement
    ("require_before_call", cond("require_before_call")),
    ("if_whitespace_before_branch", cond("if_whitespace_before_branch")),
    ("if_braced_branch", cond("if_braced_branch")),
    ("if_call_in_condition", cond("if_call_in_condition")),
    ("then_nested_block", cond("then_nested_block")),
    ("unbraced_outer_control", setline("unbraced_outer_control", "return False")),
    ("require_unbraced_conditional", cond("require_unbraced_conditional")),
    ("dominance (require)", cond("dominance_require")),
    ("dominance (if-revert)", cond("dominance_if")),
    ("if_then_block", cond("if_then_block")),
    ("else_if_conditional", cond("else_if_conditional")),
    ("if_revert", cond("if_revert")),
    ("guard string contents are fully masked", sub("guard_string_contents", 'mask_literal_contents("".join(text))', '"".join(text)')),
    ("revert_statement_start: revert never counts", cond("revert_statement_start")),
    ("return_in_main_only: return never counts", cond("return_in_main_only")),
    ("return_in_main_only: return counts in helpers too", sub("return_in_main_only", "allow_return and ", "")),
    ("assembly_revert_guard", cond("assembly_revert_guard")),
    ("continue_loop_guard", cond("continue_loop_guard")),
    ("require_false_guard", cond("require_false_guard")),
    ("assert() as a guard", exact(r'r"\b(require|assert)\s*\("', r'r"\b(require)\s*\("')),
    ("guard_reassigned", cond("guard_reassigned")),
    ("guard_alias_reassignment", setline("guard_alias_reassignment", "guard_names = idents(cond)")),
    ("loop_carried_reassignment", setline("loop_carried_reassignment", "return False")),
    ("alias_local", cond("alias_local")),
    ("alias_reverse", cond("alias_reverse")),
    ("ALIAS_PASSES: one pass", exact("ALIAS_PASSES = 16", "ALIAS_PASSES = 1")),
    ("helper_recursion", setline("helper_recursion", "for m in []:")),
    ("helper_cycle_guard", cond("helper_cycle_guard"), True),
    ("helper_body_end", sub("helper_body_end", "g.body_end - 1", "g.body_start")),
    ("enclosing_block_innermost", setline("enclosing_block_innermost", "for o, c in reversed(list(unit.pairs.items())):")),
    ("helper_before_call_only", sub("helper_before_call_only", "min(p, f.body_end)", "f.body_end")),
    ("helper_statement_start", sub("helper_statement_start", 'name in KEYWORDS or (prev and prev not in ";{}")', "name in KEYWORDS")),
    ("helper_closed_block", cond("helper_closed_block")),
    ("helper_args_reassigned", cond("helper_args_reassigned")),
    ("helper_arity", setline("helper_arity", "for g in []:")),
    ("overload_type_resolution", setline("overload_type_resolution", "return candidates")),
    ("caller_guard_propagation", setline("caller_guard_propagation", "return set()")),
    ("helper_arg_binding_target: unbound", cond("helper_arg_binding_target")),
    ("helper_arg_binding_target: over-bound", cond("helper_arg_binding_target", "True")),
    ("helper_arg_binding_data: unbound", cond("helper_arg_binding_data")),
    ("helper_arg_binding_data: over-bound", cond("helper_arg_binding_data", "True")),
    ("modifier_guards", cond("modifier_guards")),
    ("modifier_split_at_placeholder", cond("modifier_split_at_placeholder")),
    ("helper_return_not_guard", sub("helper_return_not_guard", "is_helper=not modifier", "is_helper=False")),
    ("inline_return_helper", setline("inline_return_helper", "f._ret = None")),
    ("expand_arity", cond("expand_arity")),
    ("expand_named_params", cond("expand_named_params")),
    ("expand_arg_parens", sub("expand_arg_parens", 'av if re.fullmatch(r"[\\w.\\[\\]]+", av.strip()) else "(" + av + ")"', "av")),
    ("expand_result_parens", sub("expand_result_parens", '"(" + expr + ")"', "expr")),
    ("EXPAND_ROUNDS: one round", exact("EXPAND_ROUNDS = 8", "EXPAND_ROUNDS = 1")),
    # ---- reporting
    ("report_snippet", sub("report_snippet", "lines[line - 1]", "lines[line]")),
    ("report_partial_constraints", sub("report_partial_constraints", "sorted(covered)", "[]")),
    ("same_line_dedupe", cond("same_line_dedupe")),
    ("sol_suffix_only", cond("sol_suffix_only", "True")),
    ("skip_relative_to_root", sub("skip_relative_to_root", "q.relative_to(p).parts[:-1]", "q.parts[:-1]")),
    ("file_dedupe", setline("file_dedupe", "files = list(files)")),
    ("file_order", setline("file_order", "files = list(files)")),
    ("unreadable_source", sub("unreadable_source", "(OSError, UnicodeDecodeError)", "OSError")),
    ("files_scanned_status", cond("files_scanned_status", "True")),
    ("files_scanned_status: never", cond("files_scanned_status")),
    ("findings_reported_status", cond("findings_reported_status")),
    ("human_findings_header", cond("human_findings_header", "True")),
    ("human_findings_header: never", cond("human_findings_header")),
    ("no_findings_needs_no_errors", sub("no_findings_needs_no_errors", ' and not any(s["severity"] == "ERROR" for s in statuses)', "")),
    ("source discovery skips directories named *.sol", exact("if not q.is_file():  # foundry broadcast/ dirs are named Script.s.sol", "if False:")),
    ("SKIP_PARTS: lib", exact('SKIP_PARTS = {"lib", "node_modules", "out", "cache"}', 'SKIP_PARTS = {"node_modules", "out", "cache"}')),
    ("SKIP_PARTS: node_modules", exact('SKIP_PARTS = {"lib", "node_modules", "out", "cache"}', 'SKIP_PARTS = {"lib", "out", "cache"}')),
    ("SKIP_PARTS: out", exact('SKIP_PARTS = {"lib", "node_modules", "out", "cache"}', 'SKIP_PARTS = {"lib", "node_modules", "cache"}')),
    ("SKIP_PARTS: cache", exact('SKIP_PARTS = {"lib", "node_modules", "out", "cache"}', 'SKIP_PARTS = {"lib", "node_modules", "out"}')),
] + [(f"tokenish method: {m}", method_mut(m)) for m in TOKEN_METHODS]


def run_mutant(item):
    name, fn = item[0], item[1]
    crash_ok = len(item) > 2 and item[2]
    text = fn(TOOL.read_text())
    d = Path(tempfile.mkdtemp(prefix=".selftest_tmp.", dir=CHECK_ROOT))
    try:
        mp = d / "detect.py"
        mp.write_text(text)
        fails, crashed = fixture_failures(mp)
        if not fails and not crashed:
            fails = [f"behaviour: {label}" for label, ok in behaviour_checks(mp) if not ok]
        if crashed and crash_ok:  # removing this guard makes the tool abort on a fixture: the suite is RED
            return name, fails, False
        return name, fails, crashed
    finally:
        shutil.rmtree(d, ignore_errors=True)


def unbound_tags():
    declared = set(re.findall(r"# DET:(\w+)", TOOL.read_text()))
    return sorted(declared - TAGS_USED)


def main() -> int:
    if REGEN:
        regen_golden()
        return 0
    assertions = 0
    base_fails, crashed = fixture_failures(TOOL)
    if base_fails:
        for f in base_fails:
            print("FAIL fixture:", f, file=sys.stderr)
        return 1
    n_fix = len(expected_sets())
    assertions += n_fix
    pos = sum(1 for _ in FIX.glob("positive/*.sol"))
    neg = sum(1 for _ in FIX.glob("negative/*.sol"))

    for label, ok in behaviour_checks(TOOL):
        assertions += 1
        if not ok:
            print(f"FAIL behaviour: {label}", file=sys.stderr)
            return 1

    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as ex:
        results = list(ex.map(run_mutant, MUTANTS))
    unbound, crashes = [], []
    for name, fails, crashed in results:
        if crashed:
            crashes.append(name)
        elif not fails:
            unbound.append(name)
        else:
            assertions += 1
        if MATRIX:
            state = "CRASH" if crashed else ("RED" if fails else "GREEN (UNBOUND)")
            first = fails[0] if fails else "-"
            print(f"MATRIX | {name} | {state} | {first}")
    if crashes:
        print("FAIL: neutered copies crashed (invalid mutant): " + "; ".join(crashes), file=sys.stderr)
        return 1
    if unbound:
        print("FAIL: UNBOUND determinations (neutered copy still GREEN): " + "; ".join(unbound), file=sys.stderr)
        return 1
    missing = unbound_tags()
    if missing:
        print("FAIL: DET tags in detect.py that no mutant neuters: " + ", ".join(missing), file=sys.stderr)
        return 1
    assertions += 1
    print(f"selftest: {assertions} assertions passed ({pos} positive + {neg} negative fixtures, {len(MUTANTS)} neutered or mutant copies all RED, {len(TAGS_USED)} DET tags all bound)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
