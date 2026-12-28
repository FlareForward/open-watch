#!/usr/bin/env python3
"""Detect message handlers that pay out this contract's funds on the word of the message.

Rule MRU-001: a function that receives a cross-chain message (or a helper it
calls) sends tokens whose address and amount both come from the message, or
native currency whose amount comes from the message, and nothing that dominates
the transfer (a) compares the sending app with a stored value, (b) limits the
token to stored state, or (c) bounds the amount by a measured balance change or
a received-amount record.

Rule MRU-002: the token is fixed or stored but the amount comes from the
message, with no sending-app check and no proof the funds arrived.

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


TOOL_NAME = "message-refund-unbacked-payout-audit"
SKIP_PARTS = {"lib", "node_modules", "out", "cache"}
IDENT = r"[A-Za-z_$][A-Za-z0-9_$]*"
MAX_DEPTH = 4
KEYWORDS = {
    "if", "for", "while", "return", "require", "assert", "revert", "emit", "new", "function", "returns",
    "else", "do", "try", "catch", "abi", "keccak256", "address", "payable", "true", "false", "memory",
    "calldata", "storage",
}
HANDLERS = {
    "lzCompose", "lzReceive", "_lzReceive", "_nonblockingLzReceive", "ccipReceive", "_ccipReceive",
    "receiveWormholeMessages", "handle", "onOFTReceived", "xReceive",
    "executeWithToken",  # DET:axelar_external_handler
    "_executeWithToken", "sgReceive",
}
# Handlers a token or router calls after delivering: a stored msg.sender vouches for the delivered
# token and amount parameters only.  The payload is still written by whoever sent the message.
SENDER_DELIVERS = {
    "onOFTReceived",
    "sgReceive",  # DET:router_delivers
}
TOKEN_LIBS = {"SafeERC20", "SafeTransferLib", "TransferHelper", "SafeToken", "SafeERC20Upgradeable"}
MEMBER_NAME = r"(?i)allow|support|accept|trust|peer|valid|white|regist|enrol|approv|contains|known"


# --------------------------------------------------------------------------- text helpers

def mask_source(raw: str) -> str:
    """Blank comments and string contents, keeping every offset and line break."""
    pattern = re.compile(r'//[^\n]*|/\*.*?(?:\*/|\Z)|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.S)

    def blank(match: "re.Match[str]") -> str:
        text = match.group(0)
        if text[0] == "/":
            return re.sub(r"[^\n]", " ", text)  # DET:mask_comments
        if re.fullmatch(r"""["'](?:transfer|transferFrom)\([\w,\[\]]*\)["']""", text):  # DET:signature_literal_kept
            return text
        return text[0] + "_" * (len(text) - 2) + text[-1]  # DET:mask_strings

    return pattern.sub(blank, raw)


def bracket_pairs(clean: str) -> Optional[Dict[int, int]]:
    closers = {"(": ")", "[": "]", "{": "}"}
    stack: List[Tuple[str, int]] = []
    pairs: Dict[int, int] = {}
    for index, char in enumerate(clean):
        if char in closers:
            stack.append((closers[char], index))
        elif char in ")]}":
            if not stack or stack[-1][0] != char:
                return None
            pairs[stack.pop()[1]] = index
    return None if stack else pairs  # DET:unbalanced_source


def match_close(text: str, start: int) -> int:
    depth = 0
    for index in range(start, len(text)):
        if text[index] in "([{":
            depth += 1
        elif text[index] in ")]}":
            depth -= 1
            if depth == 0:
                return index
    return len(text) - 1


def split_top(text: str, delim: str) -> List[str]:
    out, depth, last, index = [], 0, 0, 0
    while index < len(text):
        char = text[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif depth == 0 and text.startswith(delim, index):
            out.append(text[last:index])
            index += len(delim)
            last = index
            continue
        index += 1
    out.append(text[last:])
    return out


def split_args(text: str) -> List[str]:
    return [a.strip() for a in split_top(text, ",")] if text.strip() else []


def strip_outer(text: str) -> str:
    text = text.strip()
    while text.startswith("(") and match_close(text, 0) == len(text) - 1:
        text = text[1:-1].strip()
    return text


CAST_RE = re.compile(r"^(?:address|payable|uint160|uint256|bytes20|bytes32|I[A-Z][A-Za-z0-9_]*)$")


def whole_call(text: str) -> Optional[Tuple[str, List[str]]]:
    """(callee, args) when the whole expression is one call."""
    text = strip_outer(text)
    match = re.match(rf"^((?:{IDENT}\s*\.\s*)*{IDENT})\s*\(", text)
    if not match or match_close(text, match.end() - 1) != len(text) - 1:
        return None
    return re.sub(r"\s+", "", match.group(1)), split_args(text[match.end():-1])


def norm(text: str) -> str:
    """Canonical form of an operand: no spaces and no type casts around it."""
    text = strip_outer(text)
    call = whole_call(text)
    if call and len(call[1]) == 1 and CAST_RE.match(call[0]):  # DET:cast_stripping
        return norm(call[1][0])
    return re.sub(r"\s+", "", text)


def reads(expr: str, names: Set[str]) -> bool:
    """expr reads one of `names` as a value: member names and index keys never count."""
    depth = 0
    for match in re.finditer(rf"\[|\]|{IDENT}", expr):
        token = match.group(0)
        if token == "[":
            depth += 1  # DET:index_key_is_not_a_value
        elif token == "]":
            depth -= 1
        elif depth == 0 and token in names:
            before = expr[:match.start()].rstrip()
            if not before.endswith("."):  # DET:member_name_is_not_a_value
                return True
    return False


def split_call(text: str) -> Optional[Tuple[str, str, List[str]]]:
    """(receiver, name, args) when the expression ends in a call; the receiver may be a cast."""
    text = strip_outer(text)
    if not text.endswith(")"):
        return None
    for match in re.finditer(r"\(", text):
        if match_close(text, match.start()) != len(text) - 1:
            continue
        head = re.match(rf"^(?:(.*)\.\s*)?({IDENT})\s*$", text[:match.start()], re.S)
        if not head:
            return None
        return (head.group(1) or "").strip(), head.group(2), split_args(text[match.end():-1])
    return None


def top_compare(text: str) -> Optional[Tuple[str, str, str]]:
    for op in ("==", "!=", ">=", "<=", ">", "<"):
        parts = split_top(text, op)
        if len(parts) == 2:
            return parts[0].strip(), op, parts[1].strip()
    return None


# --------------------------------------------------------------------------- source model

@dataclass
class Func:
    name: str
    params: List[Tuple[str, str]]
    mods: List[Tuple[str, List[str]]]
    body: Tuple[int, int]
    unit: "Unit"


@dataclass
class Contract:
    name: str
    kind: str
    bases: List[str]
    unit: "Unit"
    span: Tuple[int, int]
    funcs: List[Func] = field(default_factory=list)
    modifiers: Dict[str, Func] = field(default_factory=dict)
    state: Set[str] = field(default_factory=set)


@dataclass
class Unit:
    path: Path
    raw: str
    clean: str
    pairs: Dict[int, int]
    lines: List[int]
    contracts: List[Contract] = field(default_factory=list)

    def line(self, pos: int) -> int:
        return bisect_right(self.lines, pos)


CONTRACT_RE = re.compile(rf"\b(contract|library)\s+({IDENT})\b([^{{;]*)\{{")
HEADER_RE = re.compile(rf"\b(function|modifier)\s+({IDENT})\s*(\()?")


def parse_params(text: str) -> List[Tuple[str, str]]:
    out = []
    for piece in split_args(text):
        tokens = [t for t in piece.split() if t not in {"memory", "calldata", "storage", "payable"}]
        out.append((tokens[0], tokens[-1] if len(tokens) > 1 else "") if tokens else ("", ""))
    return out


def parse_functions(contract: Contract) -> None:
    unit = contract.unit
    clean, pairs = unit.clean, unit.pairs
    pos, end = contract.span
    spans: List[Tuple[int, int]] = []
    while True:
        match = HEADER_RE.search(clean, pos, end)
        if not match:
            break
        cursor = match.end()
        params: List[Tuple[str, str]] = []
        if match.group(3):
            close = pairs[cursor - 1]
            params = parse_params(clean[cursor:close])
            cursor = close + 1
        tail = cursor
        while cursor < end and clean[cursor] not in "{;":
            cursor = pairs[cursor] + 1 if clean[cursor] == "(" else cursor + 1
        if cursor >= end or clean[cursor] == ";":  # DET:declaration_without_body
            spans.append((match.start(), cursor))
            pos = cursor + 1
            continue
        mods = []
        header = re.sub(r"\breturns\s*\([^{]*\)", " ", clean[tail:cursor])
        for use in re.finditer(rf"({IDENT})\s*(\(([^()]*(?:\([^()]*\)[^()]*)*)\))?", header):
            mods.append((use.group(1), split_args(use.group(3) or "")))
        func = Func(match.group(2), params, mods, (cursor + 1, pairs[cursor]), unit)
        if match.group(1) == "modifier":
            contract.modifiers[func.name] = func
        else:
            contract.funcs.append(func)
        spans.append((match.start(), pairs[cursor]))
        pos = pairs[cursor] + 1
    # State variables: what is left of the contract body once functions and type blocks are removed.
    text = list(clean[contract.span[0]:contract.span[1]])
    for start, stop in spans:
        for index in range(start - contract.span[0], min(stop + 1 - contract.span[0], len(text))):
            text[index] = " "
        if stop - contract.span[0] < len(text):
            text[stop - contract.span[0]] = ";"
    body = "".join(text)
    body = re.sub(r"\b(?:struct|enum)\s+\w+\s*\{[^{}]*\}", " ", body)
    for statement in body.split(";"):
        statement = re.split(r"(?<![=!<>])=(?![=>])", statement)[0]
        names = re.findall(IDENT, statement)
        first = re.match(rf"\s*({IDENT})", statement)
        if len(names) >= 2 and first and first.group(1) not in {"event", "error", "using", "constructor", "receive", "fallback"}:
            contract.state.add(names[-1])


def parse_unit(path: Path, raw: str) -> Optional[Unit]:
    clean = mask_source(raw)
    pairs = bracket_pairs(clean)
    if pairs is None:
        return None
    lines = [0] + [m.end() for m in re.finditer("\n", raw)]
    unit = Unit(path, raw, clean, pairs, lines)
    for match in CONTRACT_RE.finditer(clean):
        opening = match.end() - 1
        header = re.sub(r"\([^()]*\)", " ", match.group(3))
        bases = [b.split(".")[-1].strip() for b in header.replace(" is ", "", 1).split(",") if b.strip()]
        contract = Contract(match.group(2), match.group(1), bases, unit, (opening + 1, pairs[opening]))
        parse_functions(contract)
        unit.contracts.append(contract)
    return unit


# --------------------------------------------------------------------------- statements

@dataclass
class Node:
    kind: str  # simple | block | if | loop | try
    pos: int
    text: str = ""
    children: List["Node"] = field(default_factory=list)
    other: Optional["Node"] = None


def parse_statement(unit: Unit, pos: int, end: int) -> Tuple[Optional[Node], int]:
    clean, pairs = unit.clean, unit.pairs
    while pos < end and (clean[pos].isspace() or clean[pos] == ";"):
        pos += 1
    if pos >= end:
        return None, end
    if clean[pos] == "{":
        return Node("block", pos, children=parse_block(unit, pos + 1, pairs[pos])), pairs[pos] + 1
    word_match = re.compile(IDENT).match(clean, pos)
    word = word_match.group(0) if word_match else ""
    if word in {"if", "for", "while"}:
        opening = clean.index("(", pos)
        close = pairs[opening]
        body, cursor = parse_statement(unit, close + 1, end)
        node = Node("if" if word == "if" else "loop", pos, clean[opening + 1:close], [body] if body else [])
        if word == "if":
            after = re.compile(r"\s*else\b").match(clean, cursor, end)
            if after:
                node.other, cursor = parse_statement(unit, after.end(), end)
        return node, cursor
    if word in {"unchecked", "assembly", "do"}:
        brace = clean.find("{", pos, end)
        if brace >= 0:
            inner = [] if word == "assembly" else parse_block(unit, brace + 1, pairs[brace])
            return Node("block", pos, children=inner), pairs[brace] + 1
    if word == "try":
        blocks: List[Node] = []
        cursor, header = pos + 3, ""
        while cursor < end:
            if clean[cursor] == "(":
                cursor = pairs[cursor] + 1
            elif clean[cursor] == "{" and clean[:cursor].rstrip()[-1:] != "}" and re.match(r"\s*value\s*:|\s*gas\s*:", clean[cursor + 1:pairs[cursor]]):
                cursor = pairs[cursor] + 1
            elif clean[cursor] == "{":
                header = header or clean[pos + 3:cursor]
                blocks.append(Node("block", cursor, children=parse_block(unit, cursor + 1, pairs[cursor])))
                cursor = pairs[cursor] + 1
                if not re.compile(r"\s*catch\b").match(clean, cursor, end):
                    break
            else:
                cursor += 1
        return Node("try", pos, header, blocks), cursor
    cursor = pos
    while cursor < end and clean[cursor] != ";":
        cursor = pairs[cursor] + 1 if clean[cursor] in "([{" else cursor + 1
    return Node("simple", pos, clean[pos:cursor]), cursor + 1


def parse_block(unit: Unit, pos: int, end: int) -> List[Node]:
    out: List[Node] = []
    while pos < end:
        node, pos = parse_statement(unit, pos, end)
        if node:
            out.append(node)
    return out


def always_exits(node: Optional[Node], helper_guard: bool) -> bool:
    if node is None:
        return False
    if node.kind == "block":
        return any(always_exits(child, helper_guard) for child in node.children)
    if node.kind == "if":
        return always_exits(node.children[0] if node.children else None, helper_guard) and always_exits(node.other, helper_guard)
    text = node.text.strip()
    if node.kind != "simple":
        return False
    if re.match(r"(?:revert\b|require\s*\(\s*false\b)", text):  # DET:revert_exits
        return True
    return bool(re.match(r"return\b", text)) and not helper_guard  # DET:return_exits


# --------------------------------------------------------------------------- analysis

@dataclass
class Env:
    tainted: Set[str] = field(default_factory=set)
    source: Set[str] = field(default_factory=set)
    structs: Set[str] = field(default_factory=set)
    local: Set[str] = field(default_factory=set)
    stored: Set[str] = field(default_factory=set)
    listed: Set[str] = field(default_factory=set)
    snapshots: Set[str] = field(default_factory=set)
    deltas: Set[str] = field(default_factory=set)
    delivered: Set[str] = field(default_factory=set)

    def copy(self) -> "Env":
        return Env(*(set(getattr(self, name)) for name in self.__dataclass_fields__))

    def merge(self, left: "Env", right: "Env") -> None:
        for name in self.__dataclass_fields__:
            a, b = getattr(left, name), getattr(right, name)
            must = name in {"source", "stored", "listed", "snapshots", "deltas", "delivered"}
            value = a & b if must else a | b  # DET:branch_join
            setattr(self, name, value)


BALANCE_RE = re.compile(r"\.\s*balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)|\baddress\s*\(\s*this\s*\)\s*\.\s*balance\b")
OWN_BALANCE_RE = re.compile(
    r"(?:I[A-Z]\w*\s*\([^()]*(?:\([^()]*\))?[^()]*\)|[\w.\[\]]+)\s*\.\s*balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)"
)


def without_own_balance(expr: str) -> str:
    """This contract's own balance is measured here, whichever token the message names."""
    return OWN_BALANCE_RE.sub("_measured", expr)  # DET:own_balance_is_measured


Facts = Set[str]  # "source", "caller", "tok:<expr>", "srctok:<expr>", "amt:<expr>"
FRAME_FACTS = {"source", "caller"}


class Analysis:
    def __init__(self, contract: Contract, chain: List[Contract]):
        self.contract = contract
        self.funcs: Dict[Tuple[str, int], Func] = {}
        self.modifiers: Dict[str, Func] = {}
        self.state: Set[str] = set()
        for item in chain:
            for func in item.funcs:
                self.funcs.setdefault((func.name, len(func.params)), func)
            for name, mod in item.modifiers.items():
                self.modifiers.setdefault(name, mod)
            self.state |= item.state
        self.handler = ""
        self.records: Set[str] = set()
        self.returns: Optional[List[Facts]] = None
        self.judging: Set[int] = set()
        self.found: List[Dict[str, object]] = []

    # ---- operands

    def is_source(self, expr: str, env: Env) -> bool:
        text = norm(expr)
        if text in env.source:
            return True
        call = whole_call(text)
        if not call:
            method = re.match(r"^(.*)\.(?:toAddress|addressToBytes32|bytes32ToAddress)\(\)$", text)
            return bool(method) and self.is_source(method.group(1), env)
        name, args = call
        if name == "abi.decode" and args:  # DET:decoded_sender
            return self.is_source(args[0], env)
        converter = name in {"keccak256", "abi.encode", "abi.encodePacked", "bytes", "string"} or re.search(r"(?i)bytes32|toaddress", name)
        return bool(converter) and len(args) == 1 and self.is_source(args[0], env)  # DET:converted_sender

    def is_stored(self, expr: str, env: Env) -> bool:
        """expr is read from this contract's own configuration, not from the message."""
        text = norm(expr)
        if re.fullmatch(r"0x0*[1-9a-fA-F][0-9a-fA-F]*", text):  # DET:literal_address
            return True
        call = whole_call(text)
        if call and call[0] in {"keccak256", "abi.encode", "abi.encodePacked"}:
            return bool(call[1]) and all(self.is_stored(a, env) for a in call[1])
        for inner in re.finditer(rf"{IDENT}\s*\(", text):
            if reads(text[inner.end():match_close(text, inner.end() - 1)], env.tainted):  # DET:tainted_call_not_stored
                return False
        match = re.match(IDENT, text)
        if not match:
            return False
        root = match.group(0)
        if root in {"msg", "tx", "block", "abi", "this", "type"}:  # DET:globals_not_stored
            return False
        if root in env.stored:
            return True
        if root in env.local or root in env.tainted or root in env.source:  # DET:locals_not_stored
            return False
        if root in self.state:
            return True
        # A library or interface name is code, not configuration; ALL_CAPS is an inherited constant.
        constant = root.upper() == root and not text[len(root):].startswith("(")  # DET:interface_name_is_not_a_constant
        return not root[0].isupper() or constant  # DET:type_name_not_stored

    @staticmethod
    def index_keys(expr: str) -> Tuple[str, List[str]]:
        """(mapping name, keys) when the expression is `name[key]...`."""
        text = strip_outer(expr)
        indexed = re.match(rf"^({IDENT})\s*\[", text)
        if not indexed:
            return "", []
        keys, cursor = [], indexed.end() - 1
        while cursor < len(text) and text[cursor] == "[":
            close = match_close(text, cursor)
            keys.append(text[cursor + 1:close])
            cursor = close + 1
        return indexed.group(1), keys

    # ---- guards

    def facts(self, cond: str, positive: bool, env: Env) -> Facts:
        """Bindings that hold once `cond` is known to be `positive`."""
        cond = strip_outer(cond)
        for op, every in (("||", positive), ("&&", not positive)):
            parts = split_top(cond, op)
            if len(parts) > 1:
                sets = [self.facts(p, positive, env) for p in parts]
                if every:  # DET:boolean_combination
                    return set.intersection(*sets)
                return set.union(*sets)
        if cond.startswith("!") and not cond.startswith("!="):
            return self.facts(cond[1:], not positive, env)  # DET:negation
        compare = top_compare(cond)
        if not compare:
            return self.membership(cond, env) if positive else set()  # DET:truthiness_polarity
        left, op, right = compare
        if op in {"==", "!="}:
            for a, b in ((left, right), (right, left)):
                if b in {"true", "false"}:
                    return self.facts(a, positive == ((op == "==") == (b == "true")), env)
                if re.fullmatch(r"0|address\s*\(\s*0\s*\)|bytes32\s*\(\s*0\s*\)", b):
                    member = (op == "!=") == positive
                    return self.membership(a, env) if member else set()  # DET:nonzero_entry
            if (op == "==") != positive:  # DET:equality_polarity
                return set()
            return self.equal(left, right, env) | self.equal(right, left, env)
        if not positive:
            op = {">=": "<", "<=": ">", ">": "<=", "<": ">="}[op]
        if op in {"<=", "<"}:
            return self.bounded(left, right, env)
        return self.bounded(right, left, env)

    def keyed(self, keys: Sequence[str], env: Env) -> Facts:
        """What it means for these values to be found in a stored list or registry."""
        out: Facts = set()
        for key in keys:
            if self.is_source(key, env):
                out.add("source")
            text = norm(key)
            if re.fullmatch(rf"{IDENT}(?:\.{IDENT})*", text) and text.split(".")[0] in env.tainted:
                out.add("tok:" + text)  # DET:listed_token
        return out

    def membership(self, expr: str, env: Env) -> Facts:
        name, keys = self.index_keys(expr)
        if name:
            return self.keyed(keys, env) if self.is_stored(name, env) else set()  # DET:mapping_membership
        call = split_call(expr)
        if not call:
            return set()
        receiver, name, args = call
        if not receiver:
            target = self.funcs.get((name, len(args)))
            if target is not None:
                return self.judged(target, args, env)  # DET:helper_judged_by_body
        elif not self.is_stored(receiver, env):  # DET:registry_receiver_is_stored
            return set()
        predicate = bool(receiver) and bool(re.match(r"is[A-Z]", name))  # DET:registry_predicate
        if predicate or re.search(MEMBER_NAME, name):  # DET:membership_call
            return self.keyed(args, env)
        return set()

    def judged(self, target: Func, args: List[str], env: Env) -> Facts:
        """What a boolean helper of this contract proves when it returns something other than false."""
        if id(target) in self.judging:
            return set()
        inner, _, back = self.bind(target, args, env, set())
        saved = self.returns, self.found
        self.returns, self.found = [], []
        self.judging.add(id(target))
        self.walk(target, parse_block(target.unit, *target.body), inner, set(), (id(target),), True)
        results = self.returns
        self.judging.discard(id(target))
        self.returns, self.found = saved
        return self.to_caller(set.intersection(*results), back) if results else set()

    def equal(self, value: str, other: str, env: Env) -> Facts:
        out: Facts = set()
        stored = self.is_stored(other, env)
        if self.is_source(value, env) and stored:  # DET:source_equality
            out.add("source")
        if self.handler in SENDER_DELIVERS and norm(value) == "msg.sender" and stored:  # DET:caller_vouches
            out.add("caller")
        keys = self.index_keys(value)[1]
        if self.is_stored(value, env) and any(self.is_source(k, env) for k in keys):  # DET:source_keyed_token
            out.add("srctok:" + norm(other))
        if stored:  # DET:token_equality
            out.add("tok:" + norm(value))
        return out

    def bounded(self, amount: str, limit: str, env: Env) -> Facts:
        text = norm(limit)
        record = re.match(rf"^({IDENT})\[", text)
        is_delta = text in env.deltas or self.is_delta(limit, env)  # DET:delta_bound
        is_record = bool(record) and record.group(1) in self.records  # DET:record_bound
        return {"amt:" + norm(amount)} if is_delta or is_record else set()

    def is_delta(self, expr: str, env: Env) -> bool:
        """A balance change: a later balance (read or snapshot) minus an earlier or stored figure."""
        parts = split_top(strip_outer(expr), "-")
        if len(parts) != 2 or reads(without_own_balance(expr), env.tainted):  # DET:delta_operands_untainted
            return False
        later, earlier = parts
        measured = bool(BALANCE_RE.search(later)) or norm(later) in env.snapshots
        if not measured:  # DET:delta_needs_balance
            return False
        return bool(BALANCE_RE.search(earlier)) or norm(earlier) in env.snapshots or self.is_stored(earlier, env)

    # ---- the walk

    def walk(self, func: Func, nodes: Sequence[Node], env: Env, facts: Facts, stack: Tuple[int, ...],
             guard_only: bool) -> None:
        for node in nodes:
            if node.kind == "block":
                self.walk(func, node.children, env, facts, stack, guard_only)
            elif node.kind == "loop":
                self.calls(func, node.text, node.pos, env, facts, stack, guard_only)
                self.walk(func, node.children, env.copy(), set(facts), stack, guard_only)
            elif node.kind == "try":
                self.calls(func, node.text, node.pos, env, facts, stack, guard_only)
                for block in node.children:
                    self.walk(func, [block], env.copy(), set(facts), stack, guard_only)
            elif node.kind == "if":
                self.calls(func, node.text, node.pos, env, facts, stack, guard_only)
                yes, no = self.facts(node.text, True, env), self.facts(node.text, False, env)
                left, right = env.copy(), env.copy()
                self.walk(func, node.children, left, facts | yes, stack, guard_only)  # DET:branch_facts
                if node.other:
                    self.walk(func, [node.other], right, facts | no, stack, guard_only)  # DET:else_facts
                keeps_returns = guard_only and self.returns is None
                then_exits = always_exits(node.children[0] if node.children else None, keeps_returns)
                else_exits = always_exits(node.other, keeps_returns)
                if then_exits:
                    facts |= no  # DET:early_exit_guard
                    env.merge(right, right)
                elif else_exits:
                    facts |= yes
                    env.merge(left, left)
                else:
                    env.merge(left, right)
            else:
                self.statement(func, node, env, facts, stack, guard_only)

    def statement(self, func: Func, node: Node, env: Env, facts: Facts, stack: Tuple[int, ...],
                  guard_only: bool) -> None:
        self.calls(func, node.text, node.pos, env, facts, stack, guard_only)
        returned = re.match(r"\s*return\b(.*)", node.text, re.S)
        if returned and self.returns is not None:
            value = returned.group(1).strip()
            if value != "false":  # DET:false_return_proves_nothing
                self.returns.append(facts | self.facts(value, True, env))
        check = re.match(r"\s*(?:require|assert)\s*\(", node.text)
        if check:
            close = match_close(node.text, check.end() - 1)
            args = split_args(node.text[check.end():close])
            if args:
                facts |= self.facts(args[0], True, env)  # DET:require_guard
            return
        self.assign(node.text, env, facts)

    def record_write(self, lhs: str, rhs: str, env: Env, facts: Facts) -> None:
        """Note a mapping this handler fills from an amount that really arrived."""
        entry = re.match(rf"^({IDENT})\s*\[", lhs)
        if not entry or entry.group(1) not in self.state:
            return
        measured = norm(rhs) in env.deltas or self.is_delta(rhs, env)  # DET:measured_record
        delivered = "caller" in facts and reads(rhs, env.delivered) and not reads(rhs, env.tainted - env.delivered)
        if measured or delivered:  # DET:record_write
            self.records.add(entry.group(1))

    def assign(self, text: str, env: Env, facts: Facts) -> None:
        match = re.search(r"(?<![=!<>+\-*/%|&^])=(?![=>])", text)
        if re.match(r"\s*(?:return|emit|revert)\b", text):
            return
        compound = re.search(r"(?<![=!<>])[+\-*/|&^]=", text)
        if not match:
            if compound:
                self.record_write(text[:compound.start()].strip(), text[compound.end():].strip(), env, facts)
                return
            declared = re.match(rf"\s*{IDENT}(?:\[\d*\])*\s+(?:(?:memory|storage|calldata|payable)\s+)*({IDENT})\s*$", text)
            if declared:
                env.local.add(declared.group(1))
            return
        lhs, rhs = text[:match.start()].strip(), text[match.end():].strip()
        self.record_write(lhs, rhs, env, facts)
        tupled = lhs.startswith("(")
        targets = split_args(lhs[1:-1]) if tupled else [lhs]  # DET:tuple_assignment
        for target in targets:
            words = re.findall(rf"{IDENT}(?:\s*(?:\.\s*{IDENT}|\[[^\]]*\]))*", target)
            if not words:
                continue
            path = re.sub(r"\s+", "", words[-1])
            name = re.match(IDENT, path).group(0)
            declares = len(words) > 1
            if declares:
                env.local.add(name)
            whole = path == name
            if name in self.state and not declares and not whole:  # DET:state_write_tracked
                continue
            call = whole_call(rhs)
            indexed = bool(re.match(rf"^{IDENT}\s*\[", strip_outer(rhs)))
            from_list = (indexed or bool(call and "." in call[0])) and re.match(IDENT, strip_outer(rhs)).group(0) in self.state
            taint = reads(without_own_balance(rhs), env.tainted)  # DET:taint_assignment
            clamped = bool(re.match(r"^(?:Math\s*\.\s*)?min\s*\(", rhs)) and reads(rhs, env.deltas)
            if clamped:  # DET:min_with_delta
                taint = False
            payload_free = not reads(without_own_balance(rhs), env.tainted - env.delivered)
            if taint and payload_free and whole:  # DET:delivered_stays_delivered
                env.delivered.add(name)
            elif taint and not payload_free:
                env.delivered.discard(name)
            if taint:
                env.tainted.add(name)
            elif whole:  # DET:taint_overwrite
                env.tainted.discard(name)
            if not whole:
                continue
            for bucket, holds in (
                (env.source, self.is_source(rhs, env)),  # DET:source_alias
                (env.stored, not taint and self.is_stored(rhs, env)),  # DET:stored_local
                (env.listed, bool(from_list)),  # DET:registry_lookup
                (env.snapshots, bool(BALANCE_RE.search(rhs)) and not taint),
                (env.deltas, self.is_delta(rhs, env)),
            ):
                if holds:
                    bucket.add(name)
                else:
                    bucket.discard(name)

    # ---- calls

    def calls(self, func: Func, text: str, pos: int, env: Env, facts: Facts, stack: Tuple[int, ...],
              guard_only: bool) -> None:
        for match in re.finditer(rf"({IDENT})\s*(\{{[^{{}}]*\}})?\s*\(", text):
            name, options = match.group(1), match.group(2) or ""
            if name in KEYWORDS:
                continue
            opening = match.end() - 1
            args = split_args(text[opening + 1:match_close(text, opening)])
            before = text[:match.start()].rstrip()
            receiver = self.receiver(before[:-1]) if before.endswith(".") else ""
            where = pos + match.start()
            target = None
            if receiver in {"", "this", "super"} or receiver in self.libraries:
                target = self.libraries.get(receiver, self.funcs).get((name, len(args)))  # DET:helper_resolution
            if target is not None:
                self.enter(target, args, env, facts, stack, guard_only)
            elif not guard_only:
                self.sink(func, name, receiver, options, args, where, env, facts)

    libraries: Dict[str, Dict[Tuple[str, int], Func]] = {}

    @staticmethod
    def receiver(before: str) -> str:
        cursor = len(before.rstrip())
        before = before[:cursor]
        while cursor > 0:
            char = before[cursor - 1]
            if char in ")]":
                depth = 0
                while cursor > 0:
                    cursor -= 1
                    depth += 1 if before[cursor] in ")]" else (-1 if before[cursor] in "([" else 0)
                    if depth == 0:
                        break
            elif char.isalnum() or char in "_$.":
                cursor -= 1
            else:
                break
        return re.sub(r"\s+", "", before[cursor:])

    def bind(self, target: Func, args: List[str], env: Env, facts: Facts) -> Tuple[Env, Facts, Dict[str, str]]:
        """The helper's starting knowledge, its starting facts, and parameter to argument names."""
        inner = Env()
        passed: Facts = {f for f in facts if f in FRAME_FACTS}  # DET:facts_reach_helper
        back: Dict[str, str] = {}
        for (_, param), arg in zip(target.params, args):
            if not param:
                continue
            inner.local.add(param)
            back[param] = norm(arg)
            if reads(arg, env.tainted):  # DET:helper_argument_taint
                inner.tainted.add(param)
                if not reads(arg, env.tainted - env.delivered):  # DET:helper_argument_delivered
                    inner.delivered.add(param)
            elif self.is_stored(arg, env):
                inner.stored.add(param)
            if self.is_source(arg, env):  # DET:helper_argument_source
                inner.source.add(param)
            for bucket in ("structs", "listed", "deltas", "snapshots"):
                if norm(arg) in getattr(env, bucket):
                    getattr(inner, bucket).add(param)
            if param in inner.structs:
                inner.source.add(param + ".sender")
            for kind in ("tok:", "srctok:", "amt:"):
                if kind + norm(arg) in facts:  # DET:facts_follow_argument
                    passed.add(kind + param)
        return inner, passed, back

    @staticmethod
    def to_caller(found: Facts, back: Dict[str, str]) -> Facts:
        out: Facts = set()
        for fact in found:
            kind, _, name = fact.partition(":")
            if not name:
                out.add(fact)  # DET:helper_guard
            elif name.split(".")[0] in back:
                head, dot, rest = name.partition(".")
                out.add(f"{kind}:{back[head]}{dot}{rest}")  # DET:helper_guard_argument
        return out

    def enter(self, target: Func, args: List[str], env: Env, facts: Facts, stack: Tuple[int, ...],
              guard_only: bool) -> None:
        if id(target) in stack or len(stack) > MAX_DEPTH:  # DET:recursion_limit
            return
        inner, passed, back = self.bind(target, args, env, facts)
        collecting, self.returns = self.returns, None
        nodes = parse_block(target.unit, *target.body)
        result = set(passed)
        self.walk(target, nodes, inner, result, stack + (id(target),), guard_only)
        # What the helper required at its top level also holds for its caller after the call.
        required = self.guard_facts(target, nodes, inner.copy(), passed, stack + (id(target),))
        facts |= self.to_caller(required - passed, back)
        self.returns = collecting

    def guard_facts(self, target: Func, nodes: Sequence[Node], env: Env, facts: Facts,
                    stack: Tuple[int, ...]) -> Facts:
        out = set(facts)
        found, self.found = self.found, []
        self.walk(target, nodes, env, out, stack, True)
        self.found = found
        return out

    @staticmethod
    def encoded_transfer(args: List[str]) -> Optional[str]:
        """The amount, when the call data is an encoded token transfer out of this contract."""
        call = whole_call(args[0]) if len(args) == 1 else None
        if not call or call[0] not in {"abi.encodeWithSelector", "abi.encodeCall", "abi.encodeWithSignature"}:
            return None
        head, rest = (call[1][0], call[1][1:]) if call[1] else ("", [])
        kind = re.search(r"""(?:\.|^["'])(transfer|transferFrom)(?:\.selector$|\(|$)""", head)
        if not kind:
            return None
        if call[0] == "abi.encodeCall":
            rest = split_args(strip_outer(rest[0])) if rest else []
        if kind.group(1) == "transfer":
            return rest[1] if len(rest) == 2 else None
        return rest[2] if len(rest) == 3 and norm(rest[0]) == "this" else None

    def sink(self, func: Func, name: str, receiver: str, options: str, args: List[str], pos: int,
             env: Env, facts: Facts) -> None:
        token: Optional[str] = None
        amount: Optional[str] = None
        value = re.search(r"\bvalue\s*:\s*([^,}]+)", options)
        low = name.lstrip("_")
        library = receiver in TOKEN_LIBS or not receiver
        with_call = False
        encoded = self.encoded_transfer(args) if low == "call" and receiver else None
        if encoded:
            token, amount = receiver, encoded  # DET:sink_low_level_token
        elif value:
            amount = value.group(1)  # DET:sink_call_value
            with_call = bool(args) and args[0] not in {'""', "''"}  # DET:call_with_data_wording
        elif low in {"transfer", "send"} and len(args) == 1 and receiver:
            amount = args[0]  # DET:sink_native_transfer
        elif low in {"safeTransferETH", "sendValue", "safeTransferNative"} and len(args) == 2:
            amount = args[1]  # DET:sink_native_helper
        elif low == "functionCallWithValue" and len(args) >= 2:
            amount = args[-1] if receiver not in {"", "Address"} else args[min(2, len(args) - 1)]  # DET:sink_function_call_value
            with_call = True
        elif low in {"transfer", "safeTransfer"} and len(args) == 2 and receiver:
            token, amount = receiver, args[1]  # DET:sink_token_transfer
        elif low in {"transfer", "safeTransfer"} and len(args) == 3 and library:
            token, amount = args[0], args[2]  # DET:sink_library_transfer
        elif low in {"transferFrom", "safeTransferFrom"} and len(args) == 3 and receiver:
            if norm(args[0]) == "this":  # DET:sink_from_self
                token, amount = receiver, args[2]
        elif low in {"transferFrom", "safeTransferFrom"} and len(args) == 4 and library:
            if norm(args[1]) == "this":  # DET:sink_library_from_self
                token, amount = args[0], args[3]
        if amount is None:
            return
        delivered = env.delivered if "caller" in facts else set()  # DET:delivered_needs_caller
        token_names = env.tainted - delivered
        # A delivered amount only vouches for a payout in a token the message did not choose.
        foreign = token is not None and reads(token, token_names)  # DET:delivered_amount_needs_own_token
        names = env.tainted if foreign else token_names
        if not reads(amount, names):  # DET:amount_from_message
            return
        if "source" in facts:  # DET:source_clears
            return
        amount_parts = {norm(amount)} | {w for w in re.findall(rf"(?<![\w.]){IDENT}(?:\.{IDENT})*", re.sub(r"\s+", "", amount)) if reads(w, names)}
        if any("amt:" + part in facts for part in amount_parts):  # DET:amount_bound_clears
            return
        token_free = token is not None
        if token is not None:
            key = norm(token)
            if "srctok:" + key in facts:  # DET:app_token_entry_clears
                return
            fixed = not reads(token, token_names) or key.split(".")[0] in env.listed  # DET:token_fixed
            token_free = not fixed and "tok:" + key not in facts  # DET:token_bound
        severity_one = token is None or token_free  # DET:native_is_first_rule
        what = "native currency" if token is None else "tokens"
        if severity_one:
            rule, severity = "MRU-001", "HIGH"
            paid = "a token and amount"
            if token is None:
                paid = "native currency in an amount"
            verb = "sends native currency with the call in an amount" if with_call else f"pays out {paid}"
            binds = "" if token is None else ", limits the token to a stored value,"
            why = (
                f"This message handler {verb} taken from the message, and nothing ties the sending app "
                f"to a stored value{binds} or proves the {what} arrived, so a message from any app can draw on "
                "this contract's own balance."
            )
        else:
            rule, severity = "MRU-002", "MEDIUM"
            why = (
                "This message handler pays out an amount taken from the message in a fixed or stored token, and "
                "nothing ties the sending app to a stored value or proves the tokens arrived, so a message from "
                "any app can draw on this contract's own balance of that token."
            )
        line = func.unit.line(pos)
        missing = ["sending app checked against a stored value", "proof the funds arrived"]
        if rule == "MRU-001" and token is not None:
            missing.insert(1, "token limited to a stored value")
        self.found.append({
            "rule_id": rule,
            "severity": severity,
            "file": str(func.unit.path),
            "line": line,
            "contract": self.contract.name,
            "function": func.name,
            "handler": self.handler,
            "snippet": func.unit.raw.split("\n")[line - 1].strip(),  # DET:report_snippet
            "why": why,
            "missing": missing,
        })

    # ---- entry points

    def run(self, func: Func, library_checked: bool) -> None:
        self.handler = func.name
        params = func.params
        names = [p for _, p in params]
        env = Env(local={p for p in names if p}, tainted={p for p in names if p})
        self.records = set()
        facts: Facts = {"source"} if library_checked else set()
        delivered: List[str] = []
        if func.name in {"executeWithToken", "_executeWithToken"} and len(params) >= 5:
            delivered = names[-2:]  # DET:gateway_values
            facts.add("caller")  # DET:gateway_check_assumed
        elif func.name == "xReceive" and len(params) >= 6:
            delivered = names[1:3]  # DET:bridge_values
            facts.add("caller")
        elif func.name == "sgReceive" and len(params) >= 6:
            delivered = names[3:5]  # DET:router_values
        elif func.name == "onOFTReceived" and len(params) >= 6:
            delivered = names[4:5]  # DET:oft_values
        env.delivered = {p for p in delivered if p}
        source_index = {
            "lzCompose": 0,
            "receiveWormholeMessages": 2,  # DET:source_index_wormhole
            "handle": 1,  # DET:source_index_handle
            "onOFTReceived": 1,
            "sgReceive": 1,
            "xReceive": 3,  # DET:source_index_xreceive
            "executeWithToken": len(params) - 4,  # DET:source_index_axelar
            "_executeWithToken": len(params) - 4,  # DET:source_index_axelar_internal
        }.get(func.name)
        struct = ""
        if params and func.name in {"lzReceive", "_lzReceive", "_nonblockingLzReceive", "ccipReceive", "_ccipReceive"}:
            if params[0][0] == "uint16":  # DET:v1_signature
                source_index = 1
            else:
                struct = names[0]
        if source_index is not None and 0 <= source_index < len(names) and names[source_index]:
            env.source.add(names[source_index])
        nodes = parse_block(func.unit, *func.body)
        if struct:
            env.structs.add(struct)
            env.source.add(struct + ".sender")
            rewrite_delivered(nodes, struct)
            env.tainted.add("_delivered")
            env.delivered.add("_delivered")
            facts.add("caller")
        for mod_name, args in func.mods:
            mod = self.modifiers.get(mod_name)
            if mod is None:
                continue
            inner = Env()
            for (_, param), arg in zip(mod.params, args):
                inner.local.add(param)
                if self.is_source(arg, env):
                    inner.source.add(param)
                if reads(arg, env.tainted):
                    inner.tainted.add(param)
            body = parse_block(mod.unit, *mod.body)
            before = []
            for node in body:
                if node.text.strip() == "_":
                    break
                before.append(node)
            facts |= self.guard_facts(mod, before, inner, set(), ()) & FRAME_FACTS  # DET:modifier_guard
        self.walk(func, nodes, env, facts, (id(func),), False)


def rewrite_delivered(nodes: Sequence[Node], struct: str) -> None:
    """Token amounts the bridge itself delivered are not the sender's claim."""
    pattern = re.compile(rf"(?<![\w.]){re.escape(struct)}\s*\.\s*destTokenAmounts\b")
    for node in nodes:
        node.text = pattern.sub(lambda m: "_delivered".ljust(len(m.group(0))), node.text)  # DET:delivered_amounts
        rewrite_delivered(node.children, struct)
        if node.other:
            rewrite_delivered([node.other], struct)


# A library base that checks the sender before it calls the internal hook.
TOKEN_BASE = r"(?:Native|MintBurn)?(?:OFT|ONFT(?:721|1155)?)(?:V2|Core|Adapter|Pro|Fee)*(?:Upgradeable)?"
CHECKING_BASES = {
    "_lzReceive": re.compile(rf"^(?:OApp(?:Receiver)?(?:Upgradeable)?|{TOKEN_BASE})$"),  # DET:receiving_bases
    "_nonblockingLzReceive": re.compile(rf"^(?:NonblockingLzApp(?:Upgradeable)?|{TOKEN_BASE})$"),  # DET:nonblocking_bases
}


def analyze(units: Sequence[Unit]) -> List[Dict[str, object]]:
    by_name: Dict[str, List[Contract]] = {}
    for unit in units:
        for contract in unit.contracts:
            by_name.setdefault(contract.name, []).append(contract)

    def resolve(name: str, unit: Unit) -> Optional[Contract]:
        options = by_name.get(name, [])
        local = [c for c in options if c.unit is unit]
        if local:
            return local[0]
        return options[0] if len(options) == 1 else None

    def chain(contract: Contract) -> List[Contract]:
        out, queue = [], [contract]
        while queue:
            item = queue.pop(0)
            if any(item is seen for seen in out):
                continue
            out.append(item)
            for base in reversed(item.bases):
                parent = resolve(base, item.unit)  # DET:inheritance
                if parent:
                    queue.append(parent)
        return out

    Analysis.libraries = {
        c.name: {(f.name, len(f.params)): f for f in c.funcs}
        for unit in units for c in unit.contracts if c.kind == "library"
    }
    inherited = {
        id(parent)
        for unit in units for c in unit.contracts for base in c.bases
        for parent in [resolve(base, unit)] if parent is not None and parent is not c
    }
    findings: Dict[Tuple[str, int], Dict[str, object]] = {}
    for unit in units:
        for contract in unit.contracts:
            if contract.kind == "library" or id(contract) in inherited:  # DET:leaf_contracts_only
                continue
            parts = chain(contract)
            analysis = Analysis(contract, parts)
            roots = [f for f in analysis.funcs.values()
                     if f.name in HANDLERS
                     and (f.name != "handle" or [t for t, _ in f.params] == ["uint32", "bytes32", "bytes"])]  # DET:handle_signature
            bodies = " ".join(f.unit.clean[f.body[0]:f.body[1]] for f in roots)
            unseen = {base for item in parts for base in item.bases if resolve(base, item.unit) is None}
            for func in roots:
                if re.search(rf"(?<![\w.]){re.escape(func.name)}\s*\(", bodies):  # DET:called_hook_is_not_a_root
                    continue
                pattern = CHECKING_BASES.get(func.name)
                checked = bool(pattern) and any(pattern.match(base) for base in unseen)  # DET:library_sender_check
                analysis.run(func, checked)
            for finding in analysis.found:
                key = (str(finding["file"]), int(finding["line"]))
                if key not in findings or finding["rule_id"] < findings[key]["rule_id"]:  # DET:worst_path_wins
                    findings[key] = finding
    return [findings[key] for key in sorted(findings)]


# --------------------------------------------------------------------------- reporting

def make_status(status: str, severity: str, message: str, **extra: object) -> Dict[str, object]:
    out: Dict[str, object] = {"status": status, "severity": severity, "message": message}
    out.update(extra)
    return out


def collect_solidity_files(inputs: Sequence[str]) -> Tuple[List[Path], List[Dict[str, object]]]:
    files: List[Path] = []
    statuses: List[Dict[str, object]] = []
    if not inputs:
        statuses.append(make_status("NO_INPUT_PATHS", "ERROR", "No input paths were given."))
        return files, statuses
    for item in inputs:
        path = Path(item)
        if not path.exists():
            statuses.append(make_status("PATH_UNREADABLE", "ERROR", f"Path does not exist: {item}", path=item))
        elif path.is_file():
            if path.suffix == ".sol":  # DET:sol_suffix_only
                files.append(path)
            else:
                statuses.append(make_status("PATH_UNREADABLE", "ERROR", f"Not a .sol file: {item}", path=item))
        else:
            for child in path.rglob("*.sol"):
                if not child.is_file():  # DET:directory_named_sol
                    continue
                if SKIP_PARTS & set(child.relative_to(path).parts[:-1]):  # DET:vendored_skip
                    continue
                files.append(child)
    files = sorted(set(files))  # DET:file_dedupe
    if not files and not statuses:
        statuses.append(make_status("NO_SOLIDITY_SOURCES", "ERROR", "No .sol files found under the given paths."))
    return files, statuses


def build_report(inputs: Sequence[str]) -> Dict[str, object]:
    files, statuses = collect_solidity_files(inputs)
    units: List[Unit] = []
    readable = 0
    for path in files:
        try:
            raw = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:  # DET:unreadable_source
            statuses.append(make_status("PATH_UNREADABLE", "ERROR", f"Could not read Solidity source: {exc}", path=str(path)))
            continue
        readable += 1
        unit = parse_unit(path, raw)
        if unit is None:
            statuses.append(make_status("UNPARSEABLE", "ERROR", f"Could not parse {path}: brackets do not balance.", path=str(path)))
            continue
        units.append(unit)
    findings = analyze(units)
    errors = [str(s["message"]) for s in statuses if s["severity"] == "ERROR"]
    if readable:
        statuses.insert(0, make_status("FILES_SCANNED", "INFO", f"Scanned {readable} Solidity file(s).", count=readable))
    return {
        "schema": "openwatch.findings.v1",
        "tool": TOOL_NAME,
        "status": "review" if findings else ("error" if errors else "clean"),  # DET:errors_are_not_clean
        "summary": {"files_scanned": readable, "finding_count": len(findings), "error_count": len(errors)},
        "statuses": statuses,
        "errors": errors,
        "findings": findings,
    }


def render_human(report: Dict[str, object]) -> str:
    lines = [f"{report['tool']}: {report['status']}"]
    lines.append("summary: files_scanned={files_scanned} findings={finding_count} errors={error_count}".format(**report["summary"]))
    lines.extend(f"{s['status']}: {s['message']}" for s in report["statuses"])
    for f in report["findings"]:
        lines.append(f"{f['file']}:{f['line']}: {f['rule_id']} {f['contract']}.{f['function']}: {f['snippet']}")
        lines.append(f"    why: {f['why']}")
    if not report["findings"]:
        lines.append("findings: none")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Detect message handlers that pay out funds on the word of the message.")
    parser.add_argument("--human", action="store_true", help="Print readable output instead of JSON.")
    parser.add_argument("--enforce", action="store_true", help="Exit 1 on findings or errors.")
    parser.add_argument("inputs", nargs="*", help="Solidity files or directories to scan.")
    args = parser.parse_args(argv)
    report = build_report(args.inputs)
    print(render_human(report) if args.human else json.dumps(report, indent=2, sort_keys=True))
    if args.enforce and (report["findings"] or report["errors"]):  # DET:enforce_exit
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
