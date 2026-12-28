#!/usr/bin/env python3
"""Self-test for message-refund-unbacked-payout-audit (stdlib only).

1. Fixtures: every fixture carries `// EXPECT: RULE Contract.fn[, ...]` or `// EXPECT: none`;
   findings must match exactly, each snippet must be the source line it names.
2. Behaviour: exit codes, error inputs that are never an all-clear, vendored folders, human output.
3. Mutants: every `# DET:` line in check.py is neutered one at a time in a copy, and each
   copy must turn the suite red.  A tag with no mutant fails the selftest.
"""

from __future__ import annotations

import importlib.util
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


CHECK_ROOT = Path(__file__).resolve().parent
TOOL = CHECK_ROOT / "check.py"
FIX = CHECK_ROOT / "fixtures"
MATRIX = "--matrix" in sys.argv
SERIAL = itertools.count()


def load(path: Path):
    name = f"message_refund_check_{next(SERIAL)}"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def expected():
    out = {}
    for path in sorted(FIX.glob("*/*.sol")):
        header = re.search(r"^// EXPECT: (.*)$", path.read_text(encoding="utf-8"), re.M)
        if not header:
            raise SystemExit(f"FAIL: fixture without EXPECT header: {path}")
        value = header.group(1).strip()
        out[path] = set() if value == "none" else {item.strip() for item in value.split(",")}
    return out


def fixture_failures(module):
    report = module.build_report([str(FIX)])
    fails = [f"fixture error: {e}" for e in report["errors"]]
    got = {}
    for f in report["findings"]:
        path = Path(f["file"]).resolve()
        got.setdefault(path, set()).add(f"{f['rule_id']} {f['contract']}.{f['function']}")
        line = path.read_text(encoding="utf-8").split("\n")[f["line"] - 1].strip()
        if line != f["snippet"] or not re.search(r"transfer|sendValue|call", line, re.I):
            fails.append(f"{path.name}:{f['line']}: snippet does not point at the payout")
    for path, want in expected().items():
        have = got.get(path.resolve(), set())
        if have != want:
            fails.append(f"{path.name}: expected {sorted(want) or 'none'}, got {sorted(have) or 'none'}")
    return fails


def quiet_main(module, arguments):
    with open(os.devnull, "w") as sink:
        saved, sys.stdout = sys.stdout, sink
        try:
            return module.main(arguments)
        finally:
            sys.stdout = saved


def behaviour_failures(module):
    checks = []
    bad = FIX / "positive" / "ComposeRefund.sol"
    good = FIX / "negative" / "MappingSource.sol"
    report = module.build_report([str(bad)])
    checks.append(("a finding makes the status review", report["status"] == "review"))
    for name, phrase in (("RouterCall", "sends native currency with the call"),
                         ("FunctionCallValue", "sends native currency with the call"),
                         ("NativeRefund", "pays out native currency")):
        why = module.build_report([str(FIX / "positive" / f"{name}.sol")])["findings"][0]["why"]
        checks.append((f"{name} says what the call does", phrase in why))
    checks.append(("first rule names three missing bindings", len(report["findings"][0]["missing"]) == 3))
    checks.append(("why has no em dash and ends as a sentence",
                   "\u2014" not in report["findings"][0]["why"] and report["findings"][0]["why"].endswith(".")))
    checks.append(("clean file is clean", module.build_report([str(good)])["status"] == "clean"))
    checks.append(("--enforce fails on a finding", quiet_main(module, ["--enforce", str(bad)]) == 1))
    checks.append(("--enforce passes a clean file", quiet_main(module, ["--enforce", str(good)]) == 0))
    human = module.render_human(report)
    checks.append(("--human lists the finding", "MRU-001" in human and "findings: none" not in human))
    checks.append(("--human on clean says none", "findings: none" in module.render_human(module.build_report([str(good)]))))
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        checks.append(("empty folder is an error", module.build_report([folder])["status"] == "error"))
        checks.append(("missing path is an error", module.build_report([str(root / "none")])["status"] == "error"))
        checks.append(("no input is an error", module.build_report([])["status"] == "error"))
        note = root / "note.txt"
        note.write_text("contract X {}", encoding="utf-8")
        checks.append(("a non .sol file is an error", module.build_report([str(note)])["status"] == "error"))
        broken = root / "Broken.sol"
        broken.write_text("contract Broken { function f( { }\n", encoding="utf-8")
        checks.append(("unbalanced brackets are an error", module.build_report([str(broken)])["status"] == "error"))
        broken.write_bytes(b"\xff\xfe\x00")
        checks.append(("a non UTF-8 file is an error", module.build_report([str(broken)])["status"] == "error"))
        shutil.copy(bad, root / "Bad.sol")
        mixed = module.build_report([folder])
        checks.append(("findings outrank file errors", mixed["status"] == "review" and bool(mixed["errors"])))
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder) / "lib" / "project"
        for part in ("lib", "node_modules", "out", "cache"):
            (root / part).mkdir(parents=True)
            shutil.copy(bad, root / part / "Vendored.sol")
        (root / "Deploy.s.sol").mkdir()
        shutil.copy(good, root / "Clean.sol")
        report = module.build_report([str(root)])
        checks.append(("vendored folders are skipped below the root",
                       report["status"] == "clean" and report["summary"]["files_scanned"] == 1))
        twice = module.build_report([str(root / "Clean.sol"), str(root / "Clean.sol")])
        checks.append(("a repeated input is read once", twice["summary"]["files_scanned"] == 1))
    return [label for label, ok in checks if not ok]


def failures(path: Path):
    module = load(path)
    return fixture_failures(module) or behaviour_failures(module)


# Each entry: tag, text on the tagged line, replacement.
MUTANTS = [
    ("signature_literal_kept", "if re.fullmatch(", "if False and re.fullmatch("),
    ("tainted_call_not_stored", "reads(text[inner.end():match_close(text, inner.end() - 1)], env.tainted)", "False"),
    ("helper_judged_by_body", "return self.judged(target, args, env)", "return self.keyed(args, env)"),
    ("registry_receiver_is_stored", "not self.is_stored(receiver, env)", "False"),
    ("false_return_proves_nothing", 'value != "false"', "True"),
    ("axelar_external_handler", '"executeWithToken",', ""),
    ("registry_predicate", 'bool(receiver) and bool(re.match(r"is[A-Z]", name))', "False"),
    ("router_delivers", '"sgReceive",', ""),
    ("caller_vouches", "self.handler in SENDER_DELIVERS", "False"),
    ("measured_record", "norm(rhs) in env.deltas or self.is_delta(rhs, env)", "False"),
    ("record_write", "measured or delivered", "True"),
    ("state_write_tracked", " and not whole", ""),
    ("delivered_stays_delivered", "taint and payload_free and whole", "False"),
    ("helper_argument_delivered", "not reads(arg, env.tainted - env.delivered)", "False"),
    ("sink_low_level_token", "token, amount = receiver, encoded", "pass"),
    ("call_with_data_wording", """bool(args) and args[0] not in {'""', "''"}""", "False"),
    ("sink_function_call_value", "args[min(2, len(args) - 1)]", "None"),
    ("delivered_needs_caller", ' if "caller" in facts else set()', ""),
    ("delivered_amount_needs_own_token", "token is not None and reads(token, token_names)", "False"),
    ("delta_operands_untainted", " or reads(without_own_balance(expr), env.tainted)", ""),
    ("gateway_check_assumed", 'facts.add("caller")', "pass"),
    ("router_values", "names[3:5]", "[]"),
    ("oft_values", "names[4:5]", "[]"),
    ("source_index_wormhole", "2,", "9,"),
    ("source_index_handle", "1,", "9,"),
    ("source_index_xreceive", "3,", "9,"),
    ("source_index_axelar", "len(params) - 4", "9"),
    ("source_index_axelar_internal", "len(params) - 4", "1"),
    ("v1_signature", 'params[0][0] == "uint16"', "False"),
    ("receiving_bases", "(?:OApp(?:Receiver)?(?:Upgradeable)?|{TOKEN_BASE})", r"(?:OApp\w*|{TOKEN_BASE})"),
    ("nonblocking_bases", "NonblockingLzApp(?:Upgradeable)?|", ""),
    ("mask_comments", r're.sub(r"[^\n]", " ", text)', "text"),
    ("mask_strings", 'text[0] + "_" * (len(text) - 2) + text[-1]', "text"),
    ("unbalanced_source", "None if stack else pairs", "pairs"),
    ("cast_stripping", "len(call[1]) == 1 and CAST_RE.match(call[0])", "False"),
    ("index_key_is_not_a_value", "depth += 1", "depth += 0"),
    ("member_name_is_not_a_value", 'not before.endswith(".")', "True"),
    ("declaration_without_body", 'cursor >= end or clean[cursor] == ";"', "cursor >= end"),
    ("revert_exits", r're.match(r"(?:revert\b|require\s*\(\s*false\b)", text)', "False"),
    ("return_exits", "and not helper_guard", "and False"),
    ("branch_join", "a & b if must else a | b", "a & b"),
    ("literal_address", "re.fullmatch(", "False and re.fullmatch("),
    ("globals_not_stored", 'root in {"msg", "tx", "block", "abi", "this", "type"}', "False"),
    ("locals_not_stored", "root in env.local or root in env.tainted or root in env.source", "False"),
    ("interface_name_is_not_a_constant", ' and not text[len(root):].startswith("(")', ""),
    ("type_name_not_stored", "not root[0].isupper() or constant", "True"),
    ("mapping_membership", 'self.is_stored(name, env) else set()', 'False else set()'),
    ("membership_call", 'predicate or re.search(MEMBER_NAME, name)', 'False'),
    ("boolean_combination", "if every:", "if not every:"),
    ("negation", "not positive", "positive"),
    ("truthiness_polarity", "if positive else set()", ""),
    ("nonzero_entry", "if member else set()", ""),
    ("equality_polarity", '(op == "==") != positive', "False"),
    ("listed_token", 'out.add("tok:" + text)', "pass"),
    ("source_equality", "self.is_source(value, env) and stored", "False"),
    ("source_keyed_token", 'self.is_stored(value, env) and any(self.is_source(k, env) for k in keys)', 'False'),
    ("token_equality", "if stored:", "if False:"),
    ("delta_bound", "text in env.deltas or self.is_delta(limit, env)", "False"),
    ("record_bound", ' and record.group(1) in self.records', ''),
    ("delta_needs_balance", "not measured", "False"),
    ("own_balance_is_measured", 'OWN_BALANCE_RE.sub("_measured", expr)', "expr"),
    ("decoded_sender", 'name == "abi.decode" and args', "False"),
    ("converted_sender", "bool(converter) and len(args) == 1 and self.is_source(args[0], env)", "False"),
    ("branch_facts", "facts | yes", "set(facts)"),
    ("else_facts", "facts | no", "set(facts)"),
    ("early_exit_guard", "facts |= no", "facts |= set()"),
    ("require_guard", "facts |= self.facts(args[0], True, env)", "pass"),
    ("tuple_assignment", "split_args(lhs[1:-1]) if tupled else [lhs]", "[lhs]"),
    ("taint_assignment", "reads(without_own_balance(rhs), env.tainted)", "False"),
    ("min_with_delta", "if clamped:", "if False:"),
    ("taint_overwrite", "elif whole:", "elif False:"),
    ("source_alias", "self.is_source(rhs, env)", "False"),
    ("stored_local", "not taint and self.is_stored(rhs, env)", "False"),
    ("registry_lookup", "bool(from_list)", "False"),
    ("helper_resolution", "self.libraries.get(receiver, self.funcs).get((name, len(args)))", "None"),
    ("recursion_limit", "id(target) in stack or len(stack) > MAX_DEPTH", "False"),
    ("facts_reach_helper", 'f in FRAME_FACTS', 'False'),
    ("helper_argument_taint", "reads(arg, env.tainted)", "False"),
    ("helper_argument_source", "self.is_source(arg, env)", "False"),
    ("facts_follow_argument", "kind + norm(arg) in facts", "False"),
    ("helper_guard", 'out.add(fact)', 'pass'),
    ("helper_guard_argument", 'out.add(f"{kind}:{back[head]}{dot}{rest}")', 'pass'),
    ("sink_call_value", "amount = value.group(1)", "amount = None"),
    ("sink_native_transfer", "amount = args[0]", "amount = None"),
    ("sink_native_helper", "amount = args[1]", "amount = None"),
    ("sink_token_transfer", "token, amount = receiver, args[1]", "pass"),
    ("sink_library_transfer", "token, amount = args[0], args[2]", "pass"),
    ("sink_from_self", 'norm(args[0]) == "this"', "True"),
    ("sink_library_from_self", 'norm(args[1]) == "this"', "True"),
    ("amount_from_message", "not reads(amount, names)", "False"),
    ("source_clears", '"source" in facts', "False"),
    ("amount_bound_clears", 'any("amt:" + part in facts for part in amount_parts)', "False"),
    ("token_fixed", 'not reads(token, token_names) or key.split(".")[0] in env.listed', 'False'),
    ("token_bound", ' and "tok:" + key not in facts', ""),
    ("app_token_entry_clears", '"srctok:" + key in facts', "False"),
    ("native_is_first_rule", "token is None or token_free", "token_free"),
    ("report_snippet", "[line - 1]", "[line - 2]"),
    ("gateway_values", 'names[-2:]', '[]'),
    ("bridge_values", 'names[1:3]', '[]'),
    ("modifier_guard", 'facts |= self.guard_facts(mod, before, inner, set(), ()) & FRAME_FACTS', 'pass'),
    ("delivered_amounts", 'pattern.sub(lambda m: "_delivered".ljust(len(m.group(0))), node.text)', "node.text"),
    ("inheritance", "resolve(base, item.unit)", "None"),
    ("leaf_contracts_only", " or id(contract) in inherited", ""),
    ("handle_signature", '[t for t, _ in f.params] == ["uint32", "bytes32", "bytes"]', "True"),
    ("called_hook_is_not_a_root", 're.search(rf"(?<![\\w.]){re.escape(func.name)}\\s*\\(", bodies)', "False"),
    ("library_sender_check", "bool(pattern) and any(pattern.match(base) for base in unseen)", "False"),
    ("worst_path_wins", ' or finding["rule_id"] < findings[key]["rule_id"]', ' or finding["rule_id"] > findings[key]["rule_id"]'),
    ("sol_suffix_only", 'path.suffix == ".sol"', "True"),
    ("directory_named_sol", "not child.is_file()", "False"),
    ("vendored_skip", "child.relative_to(path).parts[:-1]", "child.parts[:-1]"),
    ("file_dedupe", "sorted(set(files))", "sorted(files)"),
    ("unreadable_source", "(OSError, UnicodeDecodeError)", "OSError"),
    ("errors_are_not_clean", '("error" if errors else "clean")', '"clean"'),
    ("enforce_exit", ' and (report["findings"] or report["errors"])', " and False"),
]


def mutate(text: str, tag: str, old: str, new: str) -> str:
    lines = text.split("\n")
    hits = [i for i, line in enumerate(lines) if line.rstrip().endswith("# DET:" + tag)]
    if len(hits) != 1:
        raise SystemExit(f"FAIL: DET tag {tag!r} is on {len(hits)} lines (need exactly 1)")
    if lines[hits[0]].count(old) != 1:
        raise SystemExit(f"FAIL: anchor {old!r} is not unique on the DET:{tag} line: {lines[hits[0]]!r}")
    lines[hits[0]] = lines[hits[0]].replace(old, new)
    return "\n".join(lines)


def main() -> int:
    base = failures(TOOL)
    if base:
        for line in base:
            print("FAIL:", line, file=sys.stderr)
        return 1
    source = TOOL.read_text(encoding="utf-8")
    missing = sorted(set(re.findall(r"# DET:(\w+)", source)) - {tag for tag, _, _ in MUTANTS})
    if missing:
        print("FAIL: DET tags with no mutant: " + ", ".join(missing), file=sys.stderr)
        return 1
    unbound = []
    with tempfile.TemporaryDirectory() as folder:
        for tag, old, new in MUTANTS:
            copy = Path(folder) / f"{tag}.py"
            copy.write_text(mutate(source, tag, old, new), encoding="utf-8")
            try:
                red = failures(copy)
            except RecursionError as exc:  # removing the recursion limit is itself the failure
                red = [repr(exc)]
            except SyntaxError as exc:
                raise SystemExit(f"FAIL: mutant {tag} is not valid Python: {exc}")
            except Exception as exc:
                red = [f"crash: {exc!r}"]
            if MATRIX:
                print(f"MATRIX | {tag} | {'RED' if red else 'GREEN (UNBOUND)'} | {red[0] if red else '-'}")
            if not red:
                unbound.append(tag)
    if unbound:
        print("FAIL: unbound DET tags: " + ", ".join(unbound), file=sys.stderr)
        return 1
    positives = sum(1 for _ in FIX.glob("positive/*.sol"))
    negatives = sum(1 for _ in FIX.glob("negative/*.sol"))
    print(
        f"selftest: {positives} positive + {negatives} negative fixtures passed, "
        f"{len(MUTANTS)} neutered copies all red, {len(MUTANTS)} DET tags all bound"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
