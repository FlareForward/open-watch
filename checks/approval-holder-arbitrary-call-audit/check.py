#!/usr/bin/env python3
"""Detect arbitrary low-level calls made from approval-holding contracts.

Rule AHC-001 (HIGH): a contract that users have approved (it pulls tokens with
transferFrom(msg.sender, ...), pulls from a caller-supplied `from`, or is
documented as an allowance spender) performs a low-level
`.call` / `.functionCall` / `.functionCallWithValue` / assembly `call` whose
target or calldata derives from an external parameter, and nothing in the
function constrains it with (a) a selector denylist covering
transferFrom/approve(/safeTransferFrom for NFT contracts), (b) a positive
selector allowlist of fixed non-drain selectors, (c) a `target != token` check
that covers EVERY token in use (one check against one token never clears the
finding while another approved token can still be the target), or (d) a positive
target allowlist when the call data is not caller-controlled.  A target
allowlist proves which contract is called, not what the call does.  A
balance-delta check never clears the finding.

The scanner is lexical: stdlib only, no compiler, no network, no writes to scan
targets.  Lines tagged `# DET:<name>` are the individual determinations that
selftest.py neuters one at a time to prove each is bound by a test.
"""

from __future__ import annotations

import argparse
import json
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

class ParseError(Exception):
    """A construct the lexical parser cannot place; the file is then reported UNPARSEABLE, never skipped silently."""


TOOL_NAME = "approval-holder-arbitrary-call-audit"
RULE_ID = "AHC-001"
SKIP_PARTS = {"lib", "node_modules", "out", "cache"}
IDENT = r"[A-Za-z_$][A-Za-z0-9_$]*"
KEYWORDS = {
    "if", "for", "while", "return", "require", "assert", "revert", "emit", "new",
    "function", "returns", "else", "do", "try", "catch", "abi", "keccak256", "bytes4",
}
SENDERS = {"msg.sender", "_msgSender()"}
PROPAGATE_PASSES = 32
ANALYSIS_PASSES = 32
ALIAS_PASSES = 16
EXPAND_ROUNDS = 8

SELECTOR_VALUES = {
    "transferFrom": {"23b872dd"},
    "approve": {"095ea7b3"},
    "safeTransferFrom": {"42842e0e", "b88d4fde"},
    "permit2TransferFrom": {"36c78516"},
    "safeTransferFrom1155": {"f242432a"},
}
DRAIN_ITEMS = set(SELECTOR_VALUES)
NFT_RE = re.compile(r"\b(?:IERC721\w*|ownerOf)\b")
ERC1155_RE = re.compile(r"\bIERC1155\w*\b")
PERMIT2_RE = re.compile(r"\b(?:IAllowanceTransfer|Permit2\w*|permit2)\b")
DOC_EVIDENCE_RE = re.compile(
    r"allowance\s+spender"
    r"|spender\s+of"
    r"|standing\s+approvals?"
    r"|users\s+approve"
    r"|approved?\s+(?:this|the)\s+(?:router|contract|zap|aggregator)",
    re.I,
)
TOKEN_TYPE_BASE = r"IERC\d+\w*"
TOKEN_METHOD_LIST = [
    "balanceOf", "transfer", "safeTransfer", "transferFrom", "safeTransferFrom", "approve",
    "safeApprove", "forceApprove", "allowance", "ownerOf", "totalSupply", "decimals",
    "deposit", "withdraw"]
TOKEN_METHODS = "|".join(TOKEN_METHOD_LIST)
MSGDATA_RE = re.compile(r"\bmsg\s*\.\s*data\b")
PULL_RE = re.compile(r"(?<![A-Za-z0-9_$])(permitWitnessTransferFrom|permitTransferFrom|safeTransferFrom|transferFrom)\s*\(")


# --------------------------------------------------------------------------- text helpers

def squash(s: str) -> str:
    return re.sub(r"\s+", "", s)


INNER_CAST_RE = re.compile(r"\b(?:address|payable|I[A-Z][A-Za-z0-9_]*)\(([^()]*)\)")


def norm_text(s: str) -> str:
    s = squash(s)
    prev = None
    while prev != s:
        prev = s
        s = INNER_CAST_RE.sub(r"\1", s)
    return s


def match_paren(s: str, i: int) -> int:
    """Index of the bracket closing s[i], or -1."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = []
    for j in range(i, len(s)):
        ch = s[j]
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in ")]}":
            if not stack or stack.pop() != ch:
                return -1
            if not stack:
                return j
    return -1


def split_top(s: str, delim: str) -> List[str]:
    out, depth, last, i = [], 0, 0, 0
    while i < len(s):
        ch = s[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and s.startswith(delim, i):
            out.append(s[last:i])
            i += len(delim)
            last = i
            continue
        i += 1
    out.append(s[last:])
    return out


def split_args(s: str) -> List[str]:
    if not s.strip():
        return []
    return [a.strip() for a in split_top(s, ",")]


def strip_outer(c: str) -> str:
    c = c.strip()
    while c.startswith("(") and match_paren(c, 0) == len(c) - 1:
        c = c[1:-1].strip()
    return c


def idents(text: str) -> Set[str]:
    return set(re.findall(IDENT, text)) - KEYWORDS


def expr_has(expr: str, names: Set[str]) -> bool:
    """True if expr reads one of `names` as a variable.

    Member names (after a dot) never count, and neither does anything inside `[...]`: indexing a
    storage mapping/array with a parameter does not make the loaded value attacker-chosen (and
    when the indexed base is itself tainted, the base is read outside the brackets anyway).
    """
    n = len(expr)
    depth = 0
    i = 0
    while i < n:
        ch = expr[i]
        if ch.isdigit():  # DET:number_literal
            while i < n and (expr[i].isalnum() or expr[i] in "_."):
                i += 1
            continue
        if ch.isalpha() or ch in "_$":
            j = i
            while j < n and (expr[j].isalnum() or expr[j] in "_$"):
                j += 1
            ident = expr[i:j]
            if i > 0 and expr[i - 1] == ".":  # DET:member_exclusion
                i = j
                continue
            if ident in names and depth == 0:  # DET:index_exclusion
                return True
            i = j
            continue
        if ch == "[":
            depth += 1  # DET:bracket_open
        elif ch == "]":
            depth = max(0, depth - 1)  # DET:bracket_close
        i += 1
    return False


def tainted(expr: str, names: Set[str]) -> bool:
    """expr reads a tainted name, or reads msg.data (always caller-supplied)."""
    return expr_has(expr, names) or bool(MSGDATA_RE.search(expr))  # DET:msg_data_source


# --------------------------------------------------------------------------- source model

@dataclass
class StateVar:
    name: str
    type_text: str
    is_map: bool
    is_const: bool
    init: str


@dataclass
class Func:
    name: str
    kind: str  # function | constructor | fallback | receive | modifier
    params: List[Tuple[str, str]]
    vis: str
    mods: List[Tuple[str, str]]
    start: int
    body_start: int
    body_end: int
    contract: str


@dataclass
class Contract:
    name: str
    kind: str
    bases: List[str]
    start: int
    end: int
    funcs: List[Func] = field(default_factory=list)
    state: Dict[str, StateVar] = field(default_factory=dict)


@dataclass
class Unit:
    path: Path
    raw: str
    clean: str
    comments: List[Tuple[int, str]]
    pairs: Dict[int, int]
    rev: Dict[int, int]
    line_starts: List[int]
    contracts: Dict[str, Contract]
    free_funcs: List[Func]


def mask_source(raw: str) -> Tuple[str, List[Tuple[int, str]]]:
    out: List[str] = []
    comments: List[Tuple[int, str]] = []
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if raw.startswith("//", i):  # DET:mask_line_comment
            j = raw.find("\n", i)
            j = n if j < 0 else j
            comments.append((i, raw[i:j]))
            out.append(" " * (j - i))
            i = j
        elif raw.startswith("/*", i):  # DET:mask_block_comment
            j = raw.find("*/", i + 2)
            j = n if j < 0 else j + 2
            seg = raw[i:j]
            comments.append((i, seg))
            out.append(re.sub(r"[^\n]", " ", seg))
            i = j
        elif c in "\"'":  # DET:mask_string
            j = i + 1
            while j < n and raw[j] != c and raw[j] != "\n":
                if raw[j] == "\\":
                    j += 1
                j += 1
            seg = raw[i:j + 1]
            # A Solidity function-signature literal has balanced punctuation that selector
            # analysis must retain to compute its real selector. Other string punctuation is
            # masked so it cannot corrupt bracket/statement parsing.
            signature = bool(re.fullmatch(r'''["'][A-Za-z_$][A-Za-z0-9_$]*\([^\n"']*\)["']''', seg))  # DET:mask_signature_literal
            masked = list(seg) if signature else [ch if ch.isspace() else "_" for ch in seg]
            if masked:
                masked[0] = seg[0]
            if len(masked) > 1 and seg[-1] == c:
                masked[-1] = seg[-1]
            for sm in re.finditer(r"[A-Za-z_$][A-Za-z0-9_$]*", seg):
                masked[sm.start():sm.end()] = seg[sm.start():sm.end()]
            out.append("".join(masked))
            i += len(seg)
        else:
            out.append(c)
            i += 1
    return "".join(out), comments


def build_pairs(clean: str) -> Tuple[Dict[int, int], Dict[int, int], Optional[int]]:
    closers = {"(": ")", "[": "]", "{": "}"}
    stack: List[Tuple[str, int]] = []
    pairs: Dict[int, int] = {}
    rev: Dict[int, int] = {}
    for i, ch in enumerate(clean):
        if ch in closers:
            stack.append((closers[ch], i))
        elif ch in ")]}":
            if not stack or stack[-1][0] != ch:
                return pairs, rev, i
            _, o = stack.pop()
            pairs[o] = i
            rev[i] = o
    if stack:
        return pairs, rev, stack[-1][1]
    return pairs, rev, None


CONTRACT_RE = re.compile(rf"\b(abstract\s+contract|contract|interface|library)\s+({IDENT})\b([^{{;]*)\{{")
HEADER_RE = re.compile(
    rf"\b(?:function\s+(?P<fn>{IDENT})\s*\(|(?P<kw>constructor|fallback|receive)\s*\(|modifier\s+(?P<mod>{IDENT})\s*(?P<mp>\()?)"
)
VIS_RE = re.compile(r"\b(external|public|internal|private)\b")


def parse_params(text: str) -> List[Tuple[str, str]]:
    out = []
    for piece in split_args(text):
        toks = [t for t in piece.split() if t not in {"memory", "calldata", "storage"}]
        if len(toks) >= 2 and toks[-1] != "payable":  # DET:param_named
            out.append((" ".join(toks[:-1]), toks[-1]))
        else:
            out.append((" ".join(toks), ""))
    return out


def parse_contract_body(unit: Unit, c: Contract) -> None:
    clean, pairs = unit.clean, unit.pairs
    pos = c.start
    while True:
        m = HEADER_RE.search(clean, pos, c.end)
        if not m:
            break
        if m.group("fn"):
            kind, name = "function", m.group("fn")
        elif m.group("kw"):
            kind, name = m.group("kw"), m.group("kw")
        else:
            kind, name = "modifier", m.group("mod")
        j = m.end()
        params: List[Tuple[str, str]] = []
        if m.group("mod") is not None and not m.group("mp"):  # DET:modifier_without_parens
            pass
        else:
            open_i = m.end() - 1
            close_i = pairs[open_i]
            params = parse_params(clean[open_i + 1:close_i])
            j = close_i + 1
        tail_start = j
        body_start = body_end = -1
        while j < c.end:
            ch = clean[j]
            if ch == "(":  # DET:header_skip_parens
                j = pairs[j] + 1
            elif ch == "{":
                body_start, body_end = j, pairs[j]
                break
            elif ch == ";":  # DET:header_declaration_only
                break
            else:
                j += 1
        tail = clean[tail_start:j]
        vm = VIS_RE.search(re.sub(r"returns\s*\(.*?\)", " ", tail, flags=re.S))
        vis = vm.group(1) if vm else ("internal" if kind == "modifier" else "public")  # DET:default_visibility
        mods = parse_modifier_uses(unit, tail_start, j)
        if body_start < 0:  # an abstract function/modifier declaration: nothing to analyse
            pos = j + 1
            continue
        c.funcs.append(Func(name, kind, params, vis, mods, m.start(), body_start, body_end, c.name))
        pos = body_end + 1
    parse_state_vars(unit, c)


def parse_modifier_uses(unit: Unit, a: int, b: int) -> List[Tuple[str, str]]:
    clean, pairs = unit.clean, unit.pairs
    out, i = [], a
    while i < b:
        m = re.compile(IDENT).search(clean, i, b)
        if not m:
            break
        name = m.group(0)
        j = m.end()
        k = j
        while k < b and clean[k].isspace():  # DET:modifier_use_whitespace
            k += 1
        args = ""
        if k < b and clean[k] == "(":
            close = pairs[k]
            args = clean[k + 1:close]
            j = close + 1
        out.append((name, args))
        i = j
    return out


DECL_ATTRS = r"(?:(?:public|private|internal|immutable|constant|override|transient)\s+)*"


def parse_state_vars(unit: Unit, c: Contract) -> None:
    clean, pairs = unit.clean, unit.pairs
    i, seg = c.start, c.start
    spans = []
    while i < c.end:
        ch = clean[i]
        if ch == "{":
            i = pairs[i] + 1
            seg = i  # DET:state_var_after_block
        elif ch == ";":
            spans.append((seg, i))
            i += 1
            seg = i
        else:
            i += 1
    for a, b in spans:
        text = clean[a:b].strip()
        off = a + (len(clean[a:b]) - len(clean[a:b].lstrip()))
        if text.startswith("mapping"):
            op = clean.find("(", off)
            if op not in pairs:
                raise ParseError(f"mapping declaration without parameters near offset {off}")
            cl = pairs[op]
            m = re.match(rf"\s*{DECL_ATTRS}({IDENT})\s*(?:=(.*))?$", clean[cl + 1:b], re.S)
            if not m:
                raise ParseError(f"mapping declaration without a name near offset {off}")
            c.state[m.group(1)] = StateVar(m.group(1), "mapping", True, False, "")
            continue
        m = re.match(rf"(?P<type>{IDENT}(?:\.{IDENT})?(?:\s*\[[^\]]*\])*(?:\s+payable)?)\s+(?P<attrs>{DECL_ATTRS})(?P<name>{IDENT})\s*(?:=(?P<init>.*))?$", text, re.S)
        if m:  # DET:state_var_declaration
            t = m.group("type")
            c.state[m.group("name")] = StateVar(
                m.group("name"), t, t.rstrip().endswith("]"),
                "constant" in m.group("attrs") or "immutable" in m.group("attrs"),  # DET:fixed_selector_storage
                (m.group("init") or "").strip()
            )


def parse_free_functions(unit: Unit) -> None:
    """Parse file-level free functions so contract entry points can propagate taint into them."""
    clean, pairs = unit.clean, unit.pairs
    spans = [(c.start, c.end) for c in unit.contracts.values()]
    for m in HEADER_RE.finditer(clean):
        if not m.group("fn") or any(a <= m.start() <= b for a, b in spans):
            continue
        op = m.end() - 1
        cl = pairs[op]
        params = parse_params(clean[op + 1:cl])
        j = cl + 1
        while j < len(clean):
            if clean[j] == "(":
                j = pairs[j] + 1
            elif clean[j] in "{;":
                break
            else:
                j += 1
        if j >= len(clean) or clean[j] != "{":
            continue
        tail = clean[cl + 1:j]
        vm = VIS_RE.search(re.sub(r"returns\s*\(.*?\)", " ", tail, flags=re.S))
        vis = vm.group(1) if vm else "internal"
        unit.free_funcs.append(Func(m.group("fn"), "function", params, vis, [], m.start(), j, pairs[j], "<file>"))  # DET:file_free_functions


def parse_unit(path: Path, raw: str) -> Tuple[Optional[Unit], Optional[str]]:
    clean, comments = mask_source(raw)
    pairs, rev, bad = build_pairs(clean)
    if bad is not None:  # DET:unparseable_detect
        return None, f"unbalanced bracket near offset {bad}"
    line_starts = [0] + [m.end() for m in re.finditer(r"\n", raw)]
    unit = Unit(path, raw, clean, comments, pairs, rev, line_starts, {}, [])
    try:
        for m in CONTRACT_RE.finditer(clean):
            brace = m.end() - 1
            kind = "contract" if "contract" in m.group(1) else m.group(1)
            im = re.search(r"\bis\b(.*)", m.group(3), re.S)
            bases = re.findall(IDENT, re.sub(r"\([^()]*\)", " ", im.group(1))) if im else []
            c = Contract(m.group(2), kind, bases, brace + 1, pairs[brace])
            parse_contract_body(unit, c)
            unit.contracts[c.name] = c
        parse_free_functions(unit)
    except ParseError as exc:
        return None, str(exc)
    return unit, None


def line_of(unit: Unit, pos: int) -> int:
    return bisect_right(unit.line_starts, pos)  # DET:report_line


# --------------------------------------------------------------------------- members / inheritance

@dataclass
class Members:
    contract: Contract
    chain: List[Contract]
    funcs: List[Func]
    state: Dict[str, StateVar]
    modifiers: Dict[str, Func]
    text: str = ""
    ttype: str = ""
    consts: Dict[str, str] = field(default_factory=dict)


def token_type_pattern(unit: Unit) -> str:
    """Regex alternation of type names that denote a token: IERC<n>* plus every interface/contract declared in this file with token methods."""
    names = [
        n for n, c in unit.contracts.items()
        if re.search(rf"\bfunction\s+(?:{TOKEN_METHODS})\b", unit.clean[c.start:c.end])  # DET:declared_token_type
    ]
    return "(?:" + "|".join([TOKEN_TYPE_BASE] + [re.escape(n) for n in names]) + ")"


def resolve_members(unit: Unit, c: Contract) -> Members:
    chain: List[Contract] = []
    seen: Set[str] = set()

    def walk(x: Contract) -> None:
        if x.name in seen:  # DET:inheritance_cycle_guard
            return
        seen.add(x.name)
        chain.append(x)
        for b in reversed(x.bases):
            if b in unit.contracts:  # DET:inheritance
                walk(unit.contracts[b])

    walk(c)
    funcs: List[Func] = []
    sigs: Set[Tuple[str, Tuple[str, ...]]] = set()
    state: Dict[str, StateVar] = {}
    modifiers: Dict[str, Func] = {}
    for x in chain:
        for f in x.funcs:
            if f.kind == "modifier":
                modifiers.setdefault(f.name, f)  # DET:modifier_override_order
                funcs.append(f)  # DET:modifier_bodies_are_code
                continue
            key = (f.name, tuple(squash(t) for t, _ in f.params))  # DET:override_key_types
            if f.kind == "function" and key in sigs:  # DET:override_dedupe
                continue
            sigs.add(key)
            funcs.append(f)
        for k, v in x.state.items():
            state.setdefault(k, v)
    for f in unit.free_funcs:  # DET:free_functions_in_scope
        key = (f.name, tuple(squash(t) for t, _ in f.params))
        if key not in sigs:
            sigs.add(key)
            funcs.append(f)
    text = "\n".join(unit.clean[x.start:x.end] for x in chain)  # DET:chain_text
    consts = {k: v.init for k, v in state.items() if v.is_const and v.init}  # DET:const_selector_only
    return Members(c, chain, funcs, state, modifiers, text, token_type_pattern(unit), consts)


# --------------------------------------------------------------------------- statements / taint

def mask_asm(unit: Unit, a: int, b: int) -> Tuple[str, List[Tuple[int, int]]]:
    clean = unit.clean
    text = list(clean[a:b])
    spans = []
    for m in re.finditer(r"\bassembly\b[^{;]*\{", clean[a:b]):
        o = a + m.end() - 1
        c = unit.pairs[o]
        spans.append((o, c))
        for k in range(o + 1 - a, c - a):
            text[k] = " "
    return "".join(text), spans


def statements(text: str) -> List[Tuple[int, str]]:
    out, depth, last = [], 0, 0
    for i, ch in enumerate(text):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif depth == 0 and ch in ";{}":
            out.append((last, text[last:i]))
            last = i + 1
    out.append((last, text[last:]))
    return out


def find_assign(s: str) -> int:
    depth = 0
    for i, ch in enumerate(s):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "=" and depth == 0:
            prev = s[i - 1] if i else ""
            nxt = s[i + 1] if i + 1 < len(s) else ""
            if prev in "=!<>" or nxt in "=>":
                continue
            return i
    return -1


def parse_assignment(stmt: str) -> Optional[Tuple[List[str], str]]:
    s = stmt.strip()
    while True:
        m = re.match(r"(if|while|for)\s*\(", s)
        if m:  # DET:assign_condition_prefix
            s = s[match_paren(s, m.end() - 1) + 1:].strip()
            continue
        if re.match(r"(else|do|unchecked)\b", s):  # DET:assign_else_prefix
            s = re.sub(r"^(else|do|unchecked)\b", "", s).strip()
            continue
        break
    i = find_assign(s)
    if i < 0:
        return None
    lhs, rhs = s[:i].rstrip(), s[i + 1:]
    lhs = lhs.rstrip("+-*/|&^%").rstrip()
    pieces = split_args(lhs[1:-1]) if lhs.startswith("(") and lhs.endswith(")") else [lhs]  # DET:assign_tuple
    names = []
    for p in pieces:
        flat = re.sub(r"\[[^\]]*\]", "", p)
        toks = re.findall(IDENT, flat)
        if not toks:  # DET:assign_empty_tuple_slot
            continue
        names.append(toks[0] if "." in flat else toks[-1])  # DET:assign_member_root
    return (names, rhs) if names else None


def assignments_in(unit: Unit, f: Func) -> List[Tuple[int, List[str], str]]:
    """(absolute statement start, assigned names, rhs) for every assignment in f's body."""
    body, asm = mask_asm(unit, f.body_start + 1, f.body_end)
    out = []
    for off, st in statements(body):
        a = parse_assignment(st)
        if a:
            out.append((f.body_start + 1 + off, a[0], a[1]))
    for o, c in asm:
        seg = unit.clean[o + 1:c]
        for m in re.finditer(rf"(?:^|\n)\s*(?:let\s+)?({IDENT})\s*:=\s*([^\n}}]+)", seg):
            out.append((o + 1 + m.start(1), [m.group(1)], m.group(2)))  # DET:assembly_assignments
    out.sort(key=lambda item: item[0])
    return out


def reassigned(unit: Unit, f: Func, names: Set[str], a: int, b: int) -> bool:
    """Is any of `names` assigned by a statement that starts strictly between a and b?"""
    for pos, ns, _ in assignments_in(unit, f):
        if a < pos < b and names & set(ns):
            return True
    return False


ENCODE_HEAD_RE = re.compile(r"(abi\s*\.\s*encode(?:WithSelector|WithSignature|Packed|Call)|bytes\s*\.\s*concat)\s*\(")


def encode_form(e: str) -> Optional[Tuple[str, List[str]]]:
    e = e.strip()
    m = ENCODE_HEAD_RE.match(e)
    if not m:
        m2 = re.match(r"abi\s*\.\s*encode\s*\(", e)
        if m2 and match_paren(e, m2.end() - 1) == len(e) - 1:
            return "encode", split_args(e[m2.end():-1])
        return None
    if match_paren(e, m.end() - 1) != len(e) - 1:
        return None
    name = re.sub(r"\s+", "", m.group(1))
    return name, split_args(e[m.end():-1])


def head_tainted(e: str, H: Set[str], T: Set[str]) -> bool:
    form = encode_form(e)
    if form:
        kind, args = form
        if kind == "encode":  # DET:fixed_head_encode
            return False
        return bool(args) and tainted(args[0], T)  # DET:head_first_arg
    return tainted(e, H)  # DET:head_ident


KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
MASK64 = (1 << 64) - 1


def rol64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK64 if n else x


def keccak_f1600(a: List[int]) -> None:
    for rc in KECCAK_RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol64(a[x + 5 * y], KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        a[0] ^= rc


def selector_of(signature: str) -> str:
    data = bytearray(signature.encode("ascii"))
    rate = 136
    data.append(0x01)
    data.extend(b"\x00" * ((rate - len(data) % rate) % rate))
    data[-1] ^= 0x80
    state = [0] * 25
    for off in range(0, len(data), rate):
        block = data[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        keccak_f1600(state)
    return b"".join(x.to_bytes(8, "little") for x in state)[:4].hex()


def sel_items(text: str, consts: Dict[str, str]) -> Set[str]:
    """Classify selectors by their actual four bytes, never by a suggestive identifier word."""
    t = norm_text(text)
    if re.fullmatch(IDENT, t) and t in consts:  # DET:selector_constants
        t = norm_text(consts[t])
    values = {m.group(1).lower() for m in re.finditer(r"(?i)0x([0-9a-f]{8})(?![0-9a-f])", t)}
    for m in re.finditer(r'''["']([A-Za-z_$][A-Za-z0-9_$]*\([^"']*\))["']''', t):
        try:
            values.add(selector_of(m.group(1)))  # DET:signature_selector_hash
        except UnicodeEncodeError:
            pass
    for m in re.finditer(rf"({IDENT}(?:\.{IDENT})*)\.(transferFrom|approve|safeTransferFrom)\.selector", t):
        owner, method = m.group(1).lower(), m.group(2)
        if method == "approve":
            values.add("095ea7b3")
        elif method == "transferFrom":
            values.add("36c78516" if "permit2" in owner or "allowancetransfer" in owner else "23b872dd")
        elif "1155" in owner:
            values.add("f242432a")
        else:
            values |= {"42842e0e", "b88d4fde"}
    for m in re.finditer(rf"({IDENT}(?:\.{IDENT})*)\.(transferFrom|approve|safeTransferFrom)(?![A-Za-z0-9_$.(])", t):
        owner, method = m.group(1).lower(), m.group(2)
        if method == "approve":
            values.add("095ea7b3")
        elif method == "transferFrom":
            values.add("36c78516" if "permit2" in owner or "allowancetransfer" in owner else "23b872dd")
        elif "1155" in owner:
            values.add("f242432a")
        else:
            values |= {"42842e0e", "b88d4fde"}
    return {name for name, sels in SELECTOR_VALUES.items() if values & sels}  # DET:selector_byte_match


def fixed_selector(text: str, consts: Dict[str, str]) -> bool:
    """Is `text` a compile-time selector: hex literal, X.selector, bytes4(keccak256("...")) or a constant of those?"""
    t = norm_text(text)
    if re.fullmatch(IDENT, t) and t in consts:  # DET:fixed_selector_constant
        t = norm_text(consts[t])
    if re.fullmatch(r"0x[0-9a-fA-F]{8}", t):  # DET:fixed_selector_hex
        return True
    if re.fullmatch(r"[A-Za-z_$][\w$.]*\.selector", t):  # DET:fixed_selector_member
        return True
    return bool(re.fullmatch(r"bytes4\(keccak256\(\"[^\"]*\"\)\)", t))  # DET:fixed_selector_keccak


def head_items(e: str, consts: Dict[str, str]) -> Set[str]:
    form = encode_form(e)
    if not form or form[0] == "encode" or not form[1]:  # DET:head_items_plain_encode
        return set()
    return sel_items(form[1][0], consts)


def drain_arg_tainted(data: str, T: Set[str]) -> bool:
    """For a drain selector (transferFrom/safeTransferFrom/approve) is its first argument (from / spender) caller-controlled?"""
    kind, args = encode_form(data)  # type: ignore[misc]  # callers pass a data expression head_items() already parsed
    rest = args[1:]
    if kind == "abi.encodeCall" and len(args) > 1:  # DET:drain_encodecall_tuple
        rest = split_args(strip_outer(args[1]))
    return bool(rest) and tainted(rest[0], T)  # DET:drain_arg_taint


@dataclass
class FnTaint:
    T: Set[str]
    H: Set[str]
    amap: Dict[str, str]
    body: str
    asm: List[Tuple[int, int]]


def initial_taint(f: Func) -> Tuple[Set[str], Set[str]]:
    T, H = set(), set()
    for typ, name in f.params:
        T.add(name)
        base = typ.split()[0] if typ.split() else ""
        if base == "bytes":  # DET:head_param_bytes
            H.add(name)
        elif "[" in typ:  # DET:head_param_array
            H.add(name)
        elif base[:1].isupper():  # DET:head_param_struct
            H.add(name)
    return T, H


def propagate(unit: Unit, f: Func, T0: Set[str], H0: Set[str]) -> FnTaint:
    T, H = set(T0), set(H0)
    body, asm = mask_asm(unit, f.body_start + 1, f.body_end)
    stmts = statements(body)
    asm_lines: List[Tuple[str, str]] = []
    for o, c in asm:
        for line in unit.clean[o + 1:c].splitlines():
            m = re.match(rf"\s*(?:let\s+)?({IDENT})\s*:=\s*(.+)$", line)
            if m:
                asm_lines.append((m.group(1), m.group(2)))
    amap: Dict[str, str] = {}
    for _ in range(PROPAGATE_PASSES):
        changed = False
        for _, st in stmts:
            a = parse_assignment(st)
            if not a:
                continue
            names, rhs = a
            for nm in names:
                amap[nm] = rhs
                if tainted(rhs, T) and nm not in T:  # DET:propagate_assign
                    T.add(nm)
                    changed = True
                if head_tainted(rhs, H, T) and nm not in H:  # DET:propagate_assign_head
                    H.add(nm)
                    changed = True
        for nm, rhs in asm_lines:
            amap.setdefault(nm, rhs)
            if expr_has(rhs, T) and nm not in T:  # DET:propagate_asm
                T.add(nm)
                changed = True
            if expr_has(rhs, H) and nm not in H:  # DET:propagate_asm_head
                H.add(nm)
                changed = True
        if not changed:
            break
    return FnTaint(T, H, amap, body, asm)


CALL_TOKEN_RE = re.compile(r"\.\s*(call|delegatecall)\s*(?=[\{\(]|\.\s*(?:value|gas)\s*\()")  # DET:site_delegatecall
LEGACY_OPT_RE = re.compile(r"\s*\.\s*(?:value|gas)\s*\(")
FCALL_RE = re.compile(r"\.\s*(functionCall|functionCallWithValue)\s*\(")
ASM_CALL_RE = re.compile(r"(?<![A-Za-z0-9_$.])call\s*\(")


@dataclass
class CallSite:
    pos: int
    kind: str
    target: str
    data: str
    insize: str = ""


def receiver_start(s: str, rev: Dict[int, int], dot: int) -> int:
    """Start index of the receiver expression that ends just before s[dot] (a '.')."""
    start = dot
    k = dot - 1
    while True:
        while k >= 0 and s[k].isspace():  # DET:recv_whitespace_before_dot
            k -= 1
        ch = s[k] if k >= 0 else ""
        if ch and ch in ")]":
            start = rev[k]
            k = start - 1
            while k >= 0 and s[k].isspace():  # DET:recv_whitespace_before_group
                k -= 1
            ch = s[k] if k >= 0 else ""
            if ch and ch in ")]":  # DET:recv_chained_groups
                continue
            if ch and (ch.isalnum() or ch in "_$"):  # DET:recv_group_prefix
                j = k
                while j >= 0 and (s[j].isalnum() or s[j] in "_$"):
                    j -= 1
                start = j + 1
                k = j
        elif ch and (ch.isalnum() or ch in "_$"):  # DET:recv_identifier
            j = k
            while j >= 0 and (s[j].isalnum() or s[j] in "_$"):
                j -= 1
            start = j + 1
            k = j
        else:
            return start
        if k >= 0 and s[k] == ".":  # DET:recv_member_chain
            k -= 1
            continue
        return start


def receiver_before(unit: Unit, start: int) -> Optional[str]:
    """Receiver text of the member call whose method name starts at `start`; None for a bare call."""
    clean = unit.clean
    if start == 0 or clean[start - 1] != ".":  # DET:receiver_member_call
        return None
    return clean[receiver_start(clean, unit.rev, start - 1):start - 1]


def is_library_receiver(recv: str, unit: Unit, known: Set[str]) -> bool:
    """Is `recv` a bare library/type name (not a variable, parameter or state variable)?"""
    r = squash(recv)
    if not re.fullmatch(IDENT, r) or r in known:  # DET:library_receiver_not_variable
        return False
    lib = unit.contracts.get(r)
    if lib is not None and lib.kind == "library":  # DET:library_declared
        return True
    return r[:1].isupper()  # DET:library_uppercase


def find_call_sites(unit: Unit, mem: Members, f: Func, ft: FnTaint) -> List[CallSite]:
    clean, pairs, rev = unit.clean, unit.pairs, unit.rev
    base = f.body_start + 1
    known = {n for _, n in f.params if n} | set(mem.state) | set(ft.amap)
    # work on the asm-masked copy so assembly bodies are not parsed as Solidity
    full = clean[:base] + ft.body + clean[f.body_end:]
    sites: List[CallSite] = []
    for m in CALL_TOKEN_RE.finditer(full, base, f.body_end):  # DET:site_dot_call
        j = m.end()
        if full[j] == "{":  # DET:site_call_value_block
            j = pairs[j] + 1
        while True:  # DET:site_call_legacy_options
            lm = LEGACY_OPT_RE.match(full, j)
            if not lm:
                break
            j = pairs[lm.end() - 1] + 1
        while full[j].isspace():  # DET:site_whitespace_after_options
            j += 1
        close = pairs[j]
        args = split_args(full[j + 1:close])
        sites.append(CallSite(m.start(), "." + m.group(1), full[receiver_start(full, rev, m.start()):m.start()], args[0] if args else ""))
    for m in FCALL_RE.finditer(full, base, f.body_end):
        op = m.end() - 1
        args = split_args(full[op + 1:pairs[op]])
        recv = full[receiver_start(full, rev, m.start()):m.start()]
        if is_library_receiver(recv, unit, known) and len(args) >= 2:  # DET:site_library_form
            sites.append(CallSite(m.start(), squash(recv) + "." + m.group(1), args[0], args[1]))
        elif args:  # DET:site_using_for
            sites.append(CallSite(m.start(), "." + m.group(1), recv, args[0]))
    for o, c in ft.asm:  # DET:site_assembly
        seg = unit.clean[o + 1:c]
        for m in ASM_CALL_RE.finditer(seg):
            op = o + 1 + m.end() - 1
            args = split_args(unit.clean[op + 1:pairs[op]])
            if len(args) == 7:
                insize = squash(args[4])
                data = "" if insize in {"0", "0x0"} else args[3]  # DET:asm_empty_insize
                sites.append(CallSite(o + 1 + m.start(), "assembly call", args[1], data, args[4]))
    return sites


# --------------------------------------------------------------------------- evidence

def sender_aliases(unit: Unit, f: Func) -> Set[str]:
    """Local names that hold msg.sender (address payer = msg.sender)."""
    out: Set[str] = set()
    for _ in range(ALIAS_PASSES):
        changed = False
        for _, names, rhs in assignments_in(unit, f):
            if norm_text(rhs) in SENDERS | out:
                for n in names:
                    if n not in out:  # DET:sender_alias
                        out.add(n)
                        changed = True
        if not changed:
            break
    return out


def spender_evidence(unit: Unit, mem: Members) -> List[str]:
    out: List[str] = []
    clean = unit.clean
    for f in mem.funcs:
        body = clean[f.body_start:f.body_end + 1]
        pnames = {n for _, n in f.params if n}
        known = pnames | set(mem.state) | {n for _, ns, _ in assignments_in(unit, f) for n in ns}
        aliases = sender_aliases(unit, f)
        ft = propagate(unit, f, *initial_taint(f))
        for m in PULL_RE.finditer(body):
            name = m.group(1)
            start = f.body_start + m.start()
            op = f.body_start + m.end() - 1
            args = split_args(clean[op + 1:unit.pairs[op]])
            recv = receiver_before(unit, start)
            if name.startswith("permit"):  # DET:pull_permit2
                k = 2 if len(args) >= 4 else 1  # DET:pull_permit2_short_index
            elif recv is not None and len(args) >= 4 and is_library_receiver(recv, unit, known):  # DET:pull_library_arg_index
                k = 1
            elif recv is None and any(g.name == name and len(g.params) == 4 for g in mem.funcs):  # DET:pull_helper_arg_index
                k = 1
            else:
                k = 0
            if k >= len(args):  # DET:pull_too_few_arguments
                continue
            who = norm_text(args[k])  # DET:pull_norm_cast
            if who in SENDERS:  # DET:pull_msg_sender
                out.append(f"{f.contract}.{f.name}: pulls tokens with transferFrom(msg.sender, ...)")
            elif who in aliases:  # DET:pull_sender_alias
                out.append(f"{f.contract}.{f.name}: pulls tokens with transferFrom(msg.sender, ...) through the local `{who}`")
            elif who in pnames:  # DET:pull_from_param
                out.append(f"{f.contract}.{f.name}: pulls tokens from caller-supplied `{who}`")
            elif tainted(args[k], ft.T):  # DET:pull_from_tainted_value
                out.append(f"{f.contract}.{f.name}: pulls tokens from a caller-supplied expression")
    spans = [(x.start, x.end) for x in mem.chain]  # DET:doc_scope_chain
    for pos, text in unit.comments:
        if any(a <= pos <= b for a, b in spans) and DOC_EVIDENCE_RE.search(text):  # DET:doc_evidence
            out.append(f"documented allowance spender (comment at line {line_of(unit, pos)})")
    return out


# --------------------------------------------------------------------------- guards

@dataclass
class Ctx:
    mem: Members
    TF: Set[str]
    DF: Set[str]
    SELF: Set[str]
    consts: Dict[str, str]
    contract_text: str
    ttype: str
    maps: Set[str]
    states: Set[str]
    tokmap: Dict[str, str] = field(default_factory=dict)


def parse_cond(c: str):
    c = strip_outer(c)  # DET:cond_strip_outer
    parts = split_top(c, "||")
    if len(parts) > 1:
        return ("or", [parse_cond(p) for p in parts])
    parts = split_top(c, "&&")
    if len(parts) > 1:
        return ("and", [parse_cond(p) for p in parts])
    if c.startswith("!") and not c.startswith("!="):
        return ("not", parse_cond(c[1:]))
    return ("atom", c)


def guarantee(node, truth: bool, ctx: Ctx) -> FrozenSet[str]:
    kind = node[0]
    if kind == "atom":
        return atom_cover(node[1], truth, ctx)
    if kind == "not":
        return guarantee(node[1], not truth, ctx)  # DET:logic_not
    sets = [guarantee(ch, truth, ctx) for ch in node[1]]
    union_case = (kind == "and") == truth  # and-true / or-false => every operand holds
    if union_case:  # DET:logic_union
        return frozenset().union(*sets)
    return frozenset.intersection(*sets)  # DET:logic_intersect


def tokenish(x: str, ctx: Ctx) -> bool:
    xe = re.escape(x)
    t = ctx.contract_text
    return bool(
        re.search(rf"\b{ctx.ttype}\s*\(\s*{xe}\b", t)
        or re.search(rf"\b{xe}\s*\.\s*(?:{TOKEN_METHODS})\s*\(", t)
        or re.search(rf"\b{ctx.ttype}\s+(?:(?:public|private|internal|immutable|constant|memory|calldata|storage)\s+)*{xe}\b", t)
        or re.search(rf"\b{IDENT}\s*\.\s*(?:safeTransfer|safeTransferFrom|safeApprove|forceApprove|transfer)\s*\(\s*{xe}\b", t)  # DET:tokenish_library_first_arg
    )


def caller_writable_map(ctx: Ctx, name: str) -> bool:
    t = squash(ctx.contract_text)
    return bool(re.search(rf"\b{re.escape(name)}\[msg\.sender\](?:\[[^\]]*\])*=(?!=)", t))  # DET:caller_writable_allowlist


def atom_cover(text: str, truth: bool, ctx: Ctx) -> FrozenSet[str]:
    t = norm_text(text)
    out: Set[str] = set()
    # positive allowlist lookup: STATE[target] / STATE.method(target)
    if truth:
        for tf in ctx.TF:
            tfe = re.escape(tf)
            for name in ctx.maps:  # DET:allow_mapping
                if caller_writable_map(ctx, name):
                    continue
                if re.fullmatch(rf"{re.escape(name)}(?:\[[^\[\]]*\])*\[{tfe}\](?:==true|!=0|>0|!=false)?", t):
                    out.add("allow")
            for name in ctx.states:  # DET:allow_registry_call
                if tokenish(name, ctx):  # DET:registry_excludes_tokens
                    continue
                if re.fullmatch(rf"{re.escape(name)}\.(?:is[A-Z_$][A-Za-z0-9_$]*|contains)\((?:[^()]*,)?{tfe}(?:,[^()]*)?\)", t):  # DET:registry_method_shape
                    out.add("allow")
        for sel in ctx.SELF:
            for name in ctx.maps:  # DET:selector_map_allowlist
                if caller_writable_map(ctx, name):  # DET:selector_map_caller_writable
                    continue
                if re.fullmatch(rf"{re.escape(name)}(?:\[[^\[\]]*\])*\[{re.escape(sel)}\](?:==true|!=false)?", t):
                    out.add("selmap")
    # comparisons
    m = re.fullmatch(r"(.+?)(==|!=)(.+)", t)
    if m:
        lhs, op, rhs = m.group(1), m.group(2), m.group(3)
        eq_positive = (op == "==") == truth  # the comparison says "operands are equal"
        for a, b in ((lhs, rhs), (rhs, lhs)):
            if a in ctx.TF:
                bb = ctx.tokmap.get(b, b)  # DET:helper_token_translate
                if tokenish(bb, ctx):  # DET:token_check
                    if not eq_positive:
                        out.add("tok:" + bb)  # DET:token_check_name
                elif b in ctx.states and ctx.mem.state[b].is_const and eq_positive:  # DET:allow_eq_state
                    out.add("allow")
                    out.add("pinned")  # DET:eq_state_pins_target
            if a in ctx.SELF:
                if not eq_positive:  # DET:selector_denylist
                    for item in sel_items(b, ctx.consts):
                        out.add("sel:" + item)
                elif fixed_selector(b, ctx.consts) and not sel_items(b, ctx.consts) & DRAIN_ITEMS:  # DET:selector_allowlist
                    out.add("selallow")
    return frozenset(out)  # DET:no_default_clear


def enclosing_block_end(unit: Unit, f: Func, q: int) -> Optional[int]:
    """Closing brace of the innermost block of f that contains q (pairs are recorded in closing order, so the first hit is the innermost)."""
    for o, c in unit.pairs.items():  # DET:enclosing_block_innermost
        if unit.clean[o] == "{" and f.body_start < o < q < c:
            return c
    return None


def stmt_prefix(unit: Unit, f: Func, q: int) -> str:
    """Text between the previous statement boundary and q (an `if (x)` or `else` prefix means q is conditional)."""
    clean = unit.clean
    k = q
    while k > f.body_start + 1 and clean[k - 1] not in ";{}":
        k -= 1
    return clean[k:q].strip()


def unbraced_control_prefix(unit: Unit, f: Func, q: int) -> bool:
    """Is the statement at q the unbraced body of an if/for/while?"""
    clean = unit.clean
    k = q - 1
    while k > f.body_start and clean[k].isspace():
        k -= 1
    if k <= f.body_start or clean[k] != ")" or k not in unit.rev:
        return False
    op = unit.rev[k]
    j = op - 1
    while j > f.body_start and clean[j].isspace():
        j -= 1
    e = j + 1
    while j > f.body_start and (clean[j].isalnum() or clean[j] in "_$"):
        j -= 1
    return clean[j + 1:e] in {"if", "for", "while"}  # DET:unbraced_outer_control


def loop_bodies(unit: Unit, f: Func) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    clean = unit.clean
    a, b = f.body_start + 1, f.body_end
    for m in re.finditer(r"\b(?:for|while)\s*\(", clean[a:b]):
        cl = unit.pairs[a + m.end() - 1]
        j = cl + 1
        while j < b and clean[j].isspace():
            j += 1
        if j < b and clean[j] == "{":
            out.append((j, unit.pairs[j]))
        else:
            semi = clean.find(";", j, b)
            out.append((j, semi if semi >= 0 else b))
    return out


def same_loop_iteration(unit: Unit, f: Func, q: int, p: int) -> bool:
    return any(a < q < b and a < p < b for a, b in loop_bodies(unit, f))


def reassigned_after_call_in_loop(unit: Unit, f: Func, names: Set[str], p: int) -> bool:
    for a, b in loop_bodies(unit, f):
        if a < p < b and any(p < pos < b and names & set(ns) for pos, ns, _ in assignments_in(unit, f)):
            return True  # DET:loop_carried_reassignment
    return False


def mask_literal_contents(text: str) -> str:
    """Mask complete quoted-string contents in a guard fragment while preserving offsets."""
    out = list(text)
    i = 0
    while i < len(out):
        quote = out[i]
        if quote not in "\"'":
            i += 1
            continue
        j = i + 1
        while j < len(out) and out[j] != quote and out[j] != "\n":
            out[j] = "_"
            j += 1
        i = j + 1
    return "".join(out)


def then_reverts(unit: Unit, then_a: int, then_b: int, allow_return: bool, allow_continue: bool = False) -> bool:
    """Does the then-branch unconditionally end in revert (or return, when that exits the guarded function)?"""
    clean, pairs = unit.clean, unit.pairs
    if clean[then_a] == "{":
        a, b = then_a + 1, then_b
    else:
        a, b = then_a, then_b + 1
    fragment = clean[a:b]
    if re.fullmatch(r"\s*assembly\s*\{\s*revert\s*\([^{}]*\)\s*\}\s*", fragment, re.S):  # DET:assembly_revert_guard
        return True
    text: List[str] = []
    i = a
    while i < b:
        ch = clean[i]
        if ch == "{":  # DET:then_nested_block
            text.append(";")
            i = pairs[i] + 1
            continue
        text.append(ch)
        i += 1
    guard_text = mask_literal_contents("".join(text))  # DET:guard_string_contents
    for st in split_top(guard_text, ";"):
        st = st.strip()
        conditional = re.match(r"(?:if|for|while|try|catch)\b", st)
        if not conditional and re.search(r"\brevert\b", st):  # DET:revert_statement_start
            return True
        if allow_return and re.match(r"return\b", st):  # DET:return_in_main_only
            return True
        if allow_continue and re.match(r"continue\b", st):  # DET:continue_loop_guard
            return True
        if re.match(r"(?:require|assert)\s*\(\s*false\b", st):  # DET:require_false_guard
            return True
    return False


def collect_guards(unit: Unit, f: Func, p: int, is_helper: bool = False) -> List[Tuple[str, bool, int]]:
    """Guard conditions that must hold when control reaches position p of f's body, with the position they take effect."""
    clean, pairs = unit.clean, unit.pairs
    out: List[Tuple[str, bool, int]] = []
    a, b = f.body_start + 1, f.body_end
    for m in re.finditer(r"\b(require|assert)\s*\(", clean[a:b]):
        q = a + m.start()
        if q >= p:  # DET:require_before_call
            continue
        cl = pairs[a + m.end() - 1]
        if stmt_prefix(unit, f, q) or unbraced_control_prefix(unit, f, q):  # DET:require_unbraced_conditional
            continue
        end = enclosing_block_end(unit, f, q)
        if end is not None and end < p:  # DET:dominance_require
            continue
        out.append((split_args(clean[a + m.end():cl])[0], True, cl))
    for m in re.finditer(r"\bif\s*\(", clean[a:b]):
        q = a + m.start()
        cl = pairs[a + m.end() - 1]
        j = cl + 1
        while clean[j].isspace():  # DET:if_whitespace_before_branch
            j += 1
        if clean[j] == "{":  # DET:if_braced_branch
            then_a, then_b = j, pairs[j]
        else:
            semi = clean.find(";", j)
            then_a, then_b = j, semi if semi >= 0 else b
        cond = clean[a + m.end():cl]
        if then_a < p <= then_b:  # DET:if_then_block
            out.append((cond, True, then_a))
            continue
        if then_b >= p:  # DET:if_call_in_condition
            continue
        if stmt_prefix(unit, f, q).endswith("else"):  # DET:else_if_conditional
            continue
        if unbraced_control_prefix(unit, f, q):
            continue
        end = enclosing_block_end(unit, f, q)
        if end is not None and end < p:  # DET:dominance_if
            continue
        if then_reverts(unit, then_a, then_b, not is_helper, same_loop_iteration(unit, f, q, p)):  # DET:if_revert
            out.append((cond, False, then_b))
    return out


def norm_type(t: str) -> str:
    t = re.sub(r"\b(?:memory|calldata|storage|payable)\b", "", t)
    return squash(t)


def expression_type(mem: Members, caller: Func, expr: str) -> Optional[str]:
    e = strip_outer(expr.strip())
    n = norm_text(e)
    for typ, name in caller.params:
        if name and n == name:
            return norm_type(typ)
    if n in mem.state:
        return norm_type(mem.state[n].type_text)
    m = re.match(rf"({IDENT}(?:\.{IDENT})*)\s*\(", e)
    if m:
        return norm_type(m.group(1))
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", n) or n in {"msg.sender", "address(this)"}:
        return "address"
    return None


def call_candidates(mem: Members, caller: Func, name: str, args: List[str]) -> List[Func]:
    candidates = [g for g in mem.funcs if g.name == name and g.kind == "function" and len(g.params) == len(args) and g is not caller]
    if len(candidates) <= 1:
        return candidates
    actual = [expression_type(mem, caller, a) for a in args]
    typed = []
    for g in candidates:
        formal = [norm_type(t) for t, _ in g.params]
        if all(a is None or a == p or (a == "address" and p == "address") for a, p in zip(actual, formal)):
            typed.append(g)
    return typed if typed else candidates  # DET:overload_type_resolution


def expand_once(cond: str, mem: Members) -> str:
    """Inline view helpers whose whole body is a single `return EXPR;`."""
    for f in mem.funcs:
        body = getattr(f, "_ret", None)
        if body is None:
            continue
        for m in list(re.finditer(rf"(?<![\w.]){re.escape(f.name)}\s*\(", cond))[::-1]:
            cl = match_paren(cond, m.end() - 1)
            args = split_args(cond[m.end():cl])
            if len(args) != len(f.params):  # DET:expand_arity
                continue
            if sum(1 for g in mem.funcs if g.name == f.name and len(g.params) == len(args) and getattr(g, "_ret", None) is not None) > 1:
                continue
            expr = body
            for (_, pn), av in zip(f.params, args):
                if pn:  # DET:expand_named_params
                    rep = av if re.fullmatch(r"[\w.\[\]]+", av.strip()) else "(" + av + ")"  # DET:expand_arg_parens
                    expr = re.sub(rf"\b{re.escape(pn)}\b", lambda _m, r=rep: r, expr)
            cond = cond[:m.start()] + "(" + expr + ")" + cond[cl + 1:]  # DET:expand_result_parens
    return cond


def expand_cond(cond: str, mem: Members) -> str:
    for _ in range(EXPAND_ROUNDS):
        new = expand_once(cond, mem)
        if new == cond:
            break
        cond = new
    return cond


def attach_return_bodies(unit: Unit, mem: Members) -> None:
    for f in mem.funcs:
        txt = unit.clean[f.body_start + 1:f.body_end]
        m = re.fullmatch(r"\s*return\s+(.+?)\s*;\s*", txt, re.S)
        f._ret = m.group(1) if m else None  # DET:inline_return_helper


def selector_forms(DF: Set[str], amap: Dict[str, str], extra: Set[str]) -> Set[str]:
    forms: Set[str] = set(extra)
    for d in DF:
        forms |= {f"bytes4({d})", f"bytes4({d}[:4])", f"bytes4({d}[0:4])"}  # DET:selector_slice_forms
        rhs = amap.get(d)
        if rhs:
            form = encode_form(rhs)
            if form and form[1]:  # DET:sel_head_via_local
                forms.add(norm_text(form[1][0]))
    for nm, rhs in amap.items():
        if norm_text(rhs) in forms:  # DET:selector_local_var
            forms.add(nm)
    return forms


def alias_closure(names: Set[str], amap: Dict[str, str]) -> Set[str]:
    out = set(names)
    for _ in range(ALIAS_PASSES):
        changed = False
        for nm, rhs in amap.items():
            r = norm_text(rhs)
            if nm in out and r not in out:  # DET:alias_local
                out.add(r)
                changed = True
            if r in out and nm not in out:  # DET:alias_reverse
                out.add(nm)
                changed = True
        if not changed:
            break
    return out


def coverage(unit: Unit, mem: Members, f: Func, p: int, TF: Set[str], DF: Set[str], extra_sel: Set[str],
             amap: Dict[str, str], is_helper: bool = False, tokmap: Optional[Dict[str, str]] = None,
             stack: Tuple[int, ...] = ()) -> Set[str]:
    maps = {k for k, v in mem.state.items() if v.is_map}
    ctx = Ctx(mem, TF, DF, selector_forms(DF, amap, extra_sel), mem.consts, mem.text, mem.ttype, maps, set(mem.state),
              tokmap or {})
    covered: Set[str] = set()
    for cond, sign, gpos in collect_guards(unit, f, p, is_helper):
        guard_amap: Dict[str, str] = {}
        for apos, names, rhs in assignments_in(unit, f):
            if apos >= gpos:
                break
            for name in names:
                guard_amap[name] = rhs
        guard_names = alias_closure(idents(cond), guard_amap)  # DET:guard_alias_reassignment
        if reassigned(unit, f, guard_names, gpos, p) or reassigned_after_call_in_loop(unit, f, guard_names, p):  # DET:guard_reassigned
            continue
        node = parse_cond(norm_text(expand_cond(cond, mem)))
        covered |= guarantee(node, sign, ctx)
    body_a, body_b = f.body_start + 1, min(p, f.body_end)  # DET:helper_before_call_only
    for m in re.finditer(rf"(?<![\w.$])({IDENT})\s*\(", unit.clean[body_a:body_b]):  # DET:helper_recursion
        name = m.group(1)
        q = body_a + m.start()
        prev = unit.clean[body_a:q].rstrip()[-1:]
        if name in KEYWORDS or (prev and prev not in ";{}"):  # DET:helper_statement_start
            continue
        end = enclosing_block_end(unit, f, q)
        if end is not None and end < p:  # DET:helper_closed_block
            continue
        args = split_args(unit.clean[body_a + m.end():unit.pairs[body_a + m.end() - 1]])
        if reassigned(unit, f, idents(",".join(args)), q, p):  # DET:helper_args_reassigned
            continue
        for g in call_candidates(mem, f, name, args):  # DET:helper_arity
                if id(g) in stack + (id(f),):  # DET:helper_cycle_guard
                    continue
                covered |= helper_coverage(unit, mem, g, args, TF, DF, tokmap=tokmap, stack=stack + (id(f),))
    for mname, margs in f.mods:
        mod = mem.modifiers.get(mname)
        if mod:  # DET:modifier_guards
            covered |= helper_coverage(unit, mem, mod, split_args(margs), TF, DF, modifier=True, tokmap=tokmap, stack=stack + (id(f),))
    return covered


def helper_coverage(unit: Unit, mem: Members, g: Func, args: List[str], TF: Set[str], DF: Set[str],
                    modifier: bool = False, tokmap: Optional[Dict[str, str]] = None,
                    stack: Tuple[int, ...] = ()) -> Set[str]:
    TF2: Set[str] = set()
    DF2: Set[str] = set()
    pmap: Dict[str, str] = {}
    outer = tokmap or {}
    for (_, pn), av in zip(g.params, args):
        pmap[pn] = outer.get(norm_text(av), norm_text(av))
        if norm_text(av) in TF:  # DET:helper_arg_binding_target
            TF2.add(pn)
        if norm_text(av) in DF:  # DET:helper_arg_binding_data
            DF2.add(pn)
    end = g.body_end - 1  # DET:helper_body_end
    um = re.search(r"(?<![\w$])_\s*;", unit.clean[g.body_start:g.body_end])
    if modifier and um:  # DET:modifier_split_at_placeholder
        end = g.body_start + um.start()
    ft = propagate(unit, g, set(), set())
    return coverage(unit, mem, g, end, TF2, DF2, set(), ft.amap, is_helper=not modifier, tokmap=pmap, stack=stack)  # DET:helper_return_not_guard


def tokens_in_use(mem: Members, f: Func, ft: FnTaint) -> Set[str]:
    """Token-like names the function can reach: its parameters, the contract's state, and its locals.

    The call target is deliberately not excluded: a target that is itself used as a token is
    attacker-chosen, so no `target != token` check can cover it.
    """
    ctx = Ctx(mem, set(), set(), set(), mem.consts, mem.text, mem.ttype, set(), set())
    names = {n for _, n in f.params if n}  # DET:tokens_in_use_params
    names |= set(mem.state)  # DET:tokens_in_use_state
    names |= set(ft.amap)  # DET:tokens_in_use_locals
    return {n for n in names if tokenish(n, ctx)}


def token_cover_complete(mem: Members, f: Func, ft: FnTaint, tok_cov: Set[str]) -> bool:
    """A target != token check clears only when every token in use is covered by one."""
    if not tok_cov:
        return False
    for tok in tokens_in_use(mem, f, ft):
        if not (alias_closure({tok}, ft.amap) & tok_cov):  # DET:token_all_in_use
            return False
    return True


def assembly_pull_from_sender(unit: Unit, f: Func, site: CallSite) -> bool:
    """Recognise a hand-built transferFrom buffer whose from word is caller()."""
    ptr = norm_text(site.data)
    if not re.fullmatch(IDENT, ptr):
        return False
    for o, c in mask_asm(unit, f.body_start + 1, f.body_end)[1]:
        if not (o < site.pos < c):
            continue
        before = norm_text(unit.clean[o + 1:site.pos])
        head = rf"mstore\({re.escape(ptr)},0x23b872dd[0-9a-fA-F]{{0,56}}\)"
        from_word = rf"mstore\(add\({re.escape(ptr)},(?:4|0x04)\),caller\(\)\)"
        return bool(re.search(head, before) and re.search(from_word, before))  # DET:assembly_sender_pull
    return False


ASM_WRITE_RE = re.compile(r"(?<![A-Za-z0-9_$.])(calldatacopy|mcopy|mstore8|mstore)\s*\(")
ASM_ASSIGN_RE = re.compile(rf"(?<![A-Za-z0-9_$.])({IDENT})\s*:=\s*")
ASM_FMP_RE = re.compile(r"\bmload\s*\(\s*(?:0x40|64)\s*\)")


def asm_expr_at(text: str, i: int) -> str:
    """The Yul expression starting at text[i]: a word or literal, with its argument list if it is a call."""
    m = re.compile(r"[A-Za-z0-9_$.]+").match(text, i)
    if not m:
        return ""
    j = m.end()
    while j < len(text) and text[j].isspace():
        j += 1
    if j < len(text) and text[j] == "(":
        return text[i:match_paren(text, j) + 1]
    return m.group(0)


def asm_int(expr: str) -> Optional[int]:
    e = expr.strip()
    if re.fullmatch(r"0x[0-9a-fA-F]+", e):
        return int(e, 16)
    return int(e) if re.fullmatch(r"[0-9]+", e) else None


def asm_pointer_names(expr: str) -> Set[str]:
    """Variables an offset expression is built from; `mload(0x40)` counts as one shared name."""
    s = ASM_FMP_RE.sub(" __fmp ", expr)
    return set(re.findall(rf"(?<![A-Za-z0-9_$.])({IDENT})(?![A-Za-z0-9_$])(?!\s*[(.])", s))


def assembly_buffer_is_caller_data(unit: Unit, f: Func, site: CallSite, T: Set[str]) -> bool:
    """Does any assembly write in the function put caller data where this call reads its input?

    Reads every assembly block of the function, in any order and whatever the line layout.
    """
    blocks = [unit.clean[o + 1:c] for o, c in mask_asm(unit, f.body_start + 1, f.body_end)[1]]
    text = " ; ".join(blocks)  # DET:asm_every_block
    assigns = [(m.group(1), asm_expr_at(text, m.end())) for m in ASM_ASSIGN_RE.finditer(text)]
    literals = {n: rhs for n, rhs in assigns if asm_int(rhs) is not None}

    def number(expr: str) -> Optional[int]:
        return asm_int(literals.get(expr.strip(), expr))  # DET:asm_named_literal

    buf = asm_pointer_names(site.data)
    tainted_names = set(T)
    for _ in range(ALIAS_PASSES):
        before = (len(buf), len(tainted_names))
        for name, rhs in assigns:
            calls = set(re.findall(rf"({IDENT})\s*\(", ASM_FMP_RE.sub("__fmp", rhs)))
            names = asm_pointer_names(rhs)
            if calls <= {"add", "sub", "and", "not"} and (name in buf or names & buf):  # DET:asm_buffer_alias
                buf |= names | {name}
            if expr_has(rhs, tainted_names) or "calldataload" in rhs:  # DET:asm_loaded_value
                tainted_names.add(name)
        if (len(buf), len(tainted_names)) == before:
            break
    start = number(site.data)
    size = number(site.insize)
    for m in ASM_WRITE_RE.finditer(text):
        op = m.group(1)
        args = split_args(text[m.end():match_paren(text, m.end() - 1)])
        if len(args) < 2:
            continue
        dest = number(args[0])
        if op.startswith("mstore"):
            if not (expr_has(args[1], tainted_names) or "calldataload" in args[1]):  # DET:asm_mstore_tainted_value
                continue
            if dest == 0x40:  # DET:asm_free_pointer_slot
                continue
            width: Optional[int] = 1 if op == "mstore8" else 32
        else:
            width = number(args[2]) if len(args) > 2 else None
        if asm_pointer_names(args[0]) & buf:  # DET:asm_write_to_buffer
            return True
        if start is None or dest is None:
            continue
        below_end = size is None or dest < start + size  # DET:asm_write_below_read_end
        above_start = width is None or dest + width > start  # DET:asm_write_above_read_start
        if below_end and above_start:
            return True
    return False


def caller_coverage(unit: Unit, mem: Members, callee: Func, funcs: List[Func], taints: Dict[int, FnTaint],
                    TF: Set[str], DF: Set[str], entry: Set[int], stack: Tuple[int, ...] = ()) -> Set[str]:
    """Translate a helper call-site guard into the callee's low-level call context."""
    if id(callee) in stack:
        return set()
    covered: Set[str] = set()
    for caller in funcs:
        ft = taints.get(id(caller))
        if ft is None:
            continue
        invocations: List[Tuple[int, List[str]]] = []
        for m in re.finditer(rf"(?<![\w.$]){re.escape(callee.name)}\s*\(", ft.body):
            cl = match_paren(ft.body, m.end() - 1)
            if cl < 0:
                continue
            args = split_args(ft.body[m.end():cl])
            if callee in call_candidates(mem, caller, callee.name, args):
                invocations.append((caller.body_start + 1 + m.start(), args))
        if callee.kind == "modifier":
            for mname, margs in caller.mods:
                if mname == callee.name:
                    invocations.append((caller.body_start, split_args(margs)))
        for q, args in invocations:
            outer_tf = {norm_text(av) for (_, pn), av in zip(callee.params, args) if pn in TF}
            outer_df = {norm_text(av) for (_, pn), av in zip(callee.params, args) if pn in DF}
            if not outer_tf and not outer_df:
                continue
            covered |= coverage(unit, mem, caller, q, alias_closure(outer_tf, ft.amap),
                                alias_closure(outer_df, ft.amap), set(), ft.amap)
            if id(caller) not in entry:
                covered |= caller_coverage(unit, mem, caller, funcs, taints, outer_tf, outer_df, entry,
                                           stack + (id(callee),))
    return covered  # DET:caller_guard_propagation


# --------------------------------------------------------------------------- analysis

def analyze_contract(unit: Unit, c: Contract) -> List[Dict[str, object]]:
    mem = resolve_members(unit, c)
    attach_return_bodies(unit, mem)
    evidence = spender_evidence(unit, mem)
    if not evidence:  # DET:evidence_required
        return []
    consts = mem.consts
    nft = bool(NFT_RE.search(mem.text))  # DET:nft_flavor
    erc1155 = bool(ERC1155_RE.search(mem.text))
    permit2 = bool(PERMIT2_RE.search(mem.text))
    required_sel = ({"transferFrom", "approve"}  # DET:required_erc20_selectors
                    | ({"safeTransferFrom"} if nft else set())  # DET:required_nft_selector
                    | ({"safeTransferFrom1155"} if erc1155 else set())  # DET:required_erc1155_selector
                    | ({"permit2TransferFrom"} if permit2 else set()))  # DET:required_permit2_selector
    funcs = [f for f in mem.funcs if f.kind in {"function", "fallback", "receive", "modifier"}]
    entry = {id(f) for f in funcs if f.vis in {"external", "public"} or f.kind in {"fallback", "receive"}}
    ctx: Dict[int, Tuple[Set[str], Set[str]]] = {}
    for f in funcs:
        ctx[id(f)] = initial_taint(f) if id(f) in entry else (set(), set())  # DET:entry_only_taint
    by_name: Dict[str, List[Func]] = {}
    for f in funcs:
        by_name.setdefault(f.name, []).append(f)
    taints: Dict[int, FnTaint] = {}
    for _ in range(ANALYSIS_PASSES):
        changed = False
        for f in funcs:
            T, H = ctx[id(f)]
            ft = propagate(unit, f, T, H)
            taints[id(f)] = ft
            for m in re.finditer(rf"(?<![\w.$])({IDENT})\s*\(", ft.body):
                name = m.group(1)
                if name in KEYWORDS or name not in by_name:
                    continue
                args = split_args(ft.body[m.end():match_paren(ft.body, m.end() - 1)])
                for g in call_candidates(mem, f, name, args):  # DET:call_arity
                    gT, gH = ctx[id(g)]
                    for (_, pn), av in zip(g.params, args):
                        if tainted(av, ft.T) and pn not in gT:  # DET:propagate_call_args
                            gT.add(pn)
                            changed = True
                        if head_tainted(av, ft.H, ft.T) and pn not in gH:  # DET:propagate_call_head
                            gH.add(pn)
                            changed = True
            for mname, margs in f.mods:  # DET:modifier_taint_edges
                mod = mem.modifiers.get(mname)
                if mod is None or id(mod) not in ctx:
                    continue
                args = split_args(margs)
                gT, gH = ctx[id(mod)]
                for (_, pn), av in zip(mod.params, args):
                    if tainted(av, ft.T) and pn not in gT:
                        gT.add(pn)
                        changed = True
                    if head_tainted(av, ft.H, ft.T) and pn not in gH:
                        gH.add(pn)
                        changed = True
        if not changed:
            break
    lines = unit.raw.split("\n")
    findings: List[Dict[str, object]] = []
    for f in funcs:
        ft = taints.get(id(f))
        if ft is None:
            continue
        for site in find_call_sites(unit, mem, f, ft):
            if norm_text(site.target) in SENDERS:  # DET:sender_callback_target
                continue
            tgt_t = tainted(site.target, ft.T)  # DET:target_taint
            dat_h = site.data != "" and head_tainted(site.data, ft.H, ft.T)
            caller_data = dat_h
            if site.kind == "assembly call":
                dat_h = site.data != "" and expr_has(site.data, ft.H)  # DET:asm_head_uses_head
                reasons = []
                if tgt_t and not assembly_pull_from_sender(unit, f, site):
                    reasons.append("assembly call target derives from a parameter")
                caller_data = expr_has(site.data, ft.T)  # DET:asm_body_is_caller_data
                if dat_h:
                    reasons.append("assembly call input derives from a parameter")
                if site.data == "":  # DET:asm_empty_input
                    continue
                if assembly_buffer_is_caller_data(unit, f, site, ft.T):  # DET:asm_buffer_write_is_caller_data
                    caller_data = True
            else:
                reasons = []
                if dat_h:
                    reasons.append("calldata head derives from a parameter")
                elif tgt_t and head_items(site.data, consts) & DRAIN_ITEMS and drain_arg_tainted(site.data, ft.T):  # DET:target_with_drain_selector
                    reasons.append("target derives from a parameter and calldata selects transferFrom/approve")
                    caller_data = True  # DET:drain_args_are_caller_data
            if not reasons:
                continue
            if site.kind != "assembly call" and tgt_t and not any("target" in r for r in reasons):
                reasons.append("target derives from a parameter")
            TF = alias_closure({norm_text(site.target)}, ft.amap)
            DF = alias_closure({norm_text(site.data)} if site.data else set(), ft.amap)  # DET:data_alias_closure
            extra: Set[str] = set()
            form = encode_form(site.data) if site.data else None
            if form and form[1]:  # DET:sel_head_direct
                extra.add(norm_text(form[1][0]))
            covered = coverage(unit, mem, f, site.pos, TF, DF, extra, ft.amap)
            if id(f) not in entry:
                covered |= caller_coverage(unit, mem, f, funcs, taints, TF, DF, entry)
            sel_cov = {x[4:] for x in covered if x.startswith("sel:")}
            tok_cov = {x[4:] for x in covered if x.startswith("tok:")}
            allow_clears = "pinned" in covered or ("allow" in covered and not caller_data)  # DET:allow_needs_fixed_data
            cleared = (
                allow_clears  # DET:clear_allow
                or ("allow" in covered and "selmap" in covered)  # DET:clear_list_with_selector_map
                or "selallow" in covered  # DET:clear_selector_allow
                or token_cover_complete(mem, f, ft, tok_cov)  # DET:clear_token
                or required_sel <= sel_cov  # DET:clear_selector_denylist
            )
            if cleared:  # DET:cleared_skip
                continue
            line = line_of(unit, site.pos)
            why = (
                "This contract can spend user-approved tokens and makes a "
                f"call site `{site.kind}` where {' and '.join(reasons)}, so caller-controlled "
                "call data or targets can spend those approvals."
            )
            extra_fields: Dict[str, str] = {}
            if "allow" in covered:
                why = (
                    "This contract can spend user-approved tokens, and although the target of the "
                    f"call site `{site.kind}` must be on a list the owner keeps, the call data is the "
                    "caller's, so if any listed contract is a token users approved (or anything that "
                    "moves their tokens), any caller can spend those approvals; read the list's entries."
                )
                if "delegatecall" in site.kind:  # DET:delegatecall_list_why
                    why = (
                        "This contract can spend user-approved tokens and makes a delegatecall to a target "
                        "on a list, with call data the caller writes, so a listed contract's code runs as this "
                        "contract and any caller can make it use the approvals and funds held here; read the "
                        "code of every list entry."
                    )
                extra_fields["basis_detail"] = "allowlist_with_caller_data"
            findings.append({
                "rule_id": RULE_ID,
                "severity": "HIGH",
                "file": str(unit.path),
                "line": line,
                "contract": c.name,
                "function": f.name,
                "call": site.kind,
                "snippet": lines[line - 1].strip(),  # DET:report_snippet
                "why": why,
                **extra_fields,
                "spender_evidence": evidence,
                "partial_constraints": sorted(covered),  # DET:report_partial_constraints
            })
    return findings


def scan_unit(path: Path, raw: str) -> Tuple[List[Dict[str, object]], List[Dict[str, object]]]:
    unit, err = parse_unit(path, raw)
    if unit is None:
        return [], [make_status("UNPARSEABLE", "ERROR", f"Could not parse {path}: {err}", path=str(path))]
    seen: Set[Tuple[int, str]] = set()
    findings: List[Dict[str, object]] = []
    for c in unit.contracts.values():
        for fd in analyze_contract(unit, c):
            key = (fd["line"], fd["function"])
            if key in seen:  # DET:same_line_dedupe
                continue
            seen.add(key)
            findings.append(fd)
    findings.sort(key=lambda x: x["line"])
    return findings, []


# --------------------------------------------------------------------------- reporting

def make_status(status: str, severity: str, message: str, **extra: object) -> Dict[str, object]:
    d: Dict[str, object] = {"status": status, "severity": severity, "message": message}
    d.update(extra)
    return d


def collect_solidity_files(inputs: Sequence[str]) -> Tuple[List[Path], List[Dict[str, object]]]:
    files: List[Path] = []
    statuses: List[Dict[str, object]] = []
    if not inputs:
        statuses.append(make_status("NO_INPUT_PATHS", "ERROR", "No input paths were given."))
        return files, statuses
    for item in inputs:
        p = Path(item)
        if not p.exists():
            statuses.append(make_status("PATH_UNREADABLE", "ERROR", f"Path does not exist: {item}", path=item))
        elif p.is_file():
            if p.suffix == ".sol":  # DET:sol_suffix_only
                files.append(p)
            else:
                statuses.append(make_status("PATH_UNREADABLE", "ERROR", f"Not a .sol file: {item}", path=item))
        else:
            for q in p.rglob("*.sol"):
                if not q.is_file():  # foundry broadcast/ dirs are named Script.s.sol
                    continue
                rel = q.relative_to(p).parts[:-1]  # DET:skip_relative_to_root
                if SKIP_PARTS & set(rel):
                    continue
                files.append(q)
    files = list(dict.fromkeys(files))  # DET:file_dedupe
    files = sorted(files)  # DET:file_order
    if not files and not statuses:
        statuses.append(make_status("NO_SOLIDITY_SOURCES", "ERROR", "No .sol files found under the given paths."))
    return files, statuses


def build_report(inputs: Sequence[str]) -> Dict[str, object]:
    files, statuses = collect_solidity_files(inputs)
    findings: List[Dict[str, object]] = []
    readable = 0
    for path in files:
        try:
            raw = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:  # DET:unreadable_source
            statuses.append(make_status("PATH_UNREADABLE", "ERROR", f"Could not read Solidity source: {exc}", path=str(path)))
            continue
        readable += 1
        fs, sts = scan_unit(path, raw)
        findings.extend(fs)
        statuses.extend(sts)
    if readable:  # DET:files_scanned_status
        statuses.insert(0, make_status("FILES_SCANNED", "INFO", f"Scanned {readable} Solidity file(s).", count=readable))
    if findings:  # DET:findings_reported_status
        statuses.append(make_status("FINDINGS_REPORTED", "HIGH", f"Reported {len(findings)} finding(s).", count=len(findings)))
    elif readable and not any(s["severity"] == "ERROR" for s in statuses):  # DET:no_findings_needs_no_errors
        statuses.append(make_status("NO_FINDINGS", "INFO", "No approval-holder arbitrary call findings were detected."))
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    errors = sum(1 for s in statuses if s["severity"] == "ERROR")
    return {
        "schema": "openwatch.findings.v1",
        "tool": TOOL_NAME,
        "status": "review" if findings else ("error" if errors else "pass"),
        "summary": {"files_scanned": readable, "finding_count": len(findings), "high_count": high, "error_count": errors},
        "statuses": statuses,
        "findings": findings,
    }


def render_human(report: Dict[str, object]) -> str:
    lines = [f"{report['tool']}: {report['status']}"]
    lines.append("summary: files_scanned={files_scanned} findings={finding_count} high={high_count} errors={error_count}".format(**report["summary"]))
    for s in report["statuses"]:
        extra = f" path={s['path']}" if "path" in s else ""
        lines.append(f"[{s['severity']}] {s['status']}: {s['message']}{extra}")
    if report["findings"]:  # DET:human_findings_header
        lines.append("findings:")
        for f in report["findings"]:
            lines.append(f"{f['file']}:{f['line']}: {f['severity']} {f['rule_id']} {f['contract']}.{f['function']}: {f['snippet']}")
            lines.append(f"    why: {f['why']}")
    else:
        lines.append("findings: none")
    return "\n".join(lines)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Detect arbitrary low-level calls made from approval-holding Solidity contracts.")
    ap.add_argument("--human", action="store_true", help="Print readable output instead of JSON.")
    ap.add_argument("--enforce", action="store_true", help="Exit 1 on HIGH findings or ERROR statuses.")
    ap.add_argument("inputs", nargs="*", help="Solidity files or directories to scan.")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    report = build_report(args.inputs)
    print(render_human(report) if args.human else json.dumps(report, indent=2, sort_keys=True))
    s = report["summary"]
    if args.enforce and (s["high_count"] or s["error_count"]):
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
