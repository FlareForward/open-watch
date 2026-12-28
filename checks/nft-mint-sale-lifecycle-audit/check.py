#!/usr/bin/env python3
"""Read-only detector for the NFT-mint / fixed-price-sale / bond-lot lifecycle archetype.

Detects five invariant violations of the mint/sale/lot lifecycle contract class:

  1. SUPPLY-CAP-BYPASS (HIGH)                    a variable-quantity mint whose cap
     guard does not cover the full minted amount (missing, or the off-by-one where
     the pre-loop supply is checked against MAX without adding quantity).
  2. MINT-PAYMENT-BYPASS (HIGH)                  a payable mint that mints without
     tying msg.value to price * quantity, while a price/fee constant exists.
  3. PRIVILEGED-FN-MISSING-ACCESS-CONTROL (ADVISORY/INFO) a public/external
     config/admin function carrying NO modifier of any kind AND no caller-based
     require/if-revert check in its body. Caller checks credit msg.sender,
     _msgSender() (OZ Context / ERC-2771), and one-hop local aliases
     (`address caller = msg.sender;`). Disclosed name-credit heuristic. This is
     a REVIEW PROMPT, not a proven vulnerability: it means the detector could
     not RECOGNIZE a guard; unrecognized phrasings (if/else-revert, assert-based,
     multi-hop alias, opaque internal helper) are known recognition gaps.
  4. ONE-WAY-LIFECYCLE-NOT-GUARDED (ADVISORY/INFO) a mint with no recognized
     reference to an existing closed/finalized/paused flag, or a lifecycle flag
     that appears reopenable. Flag-heuristic REVIEW PROMPTS, not proven
     vulnerabilities. A bool set AND cleared within the same function body is
     treated as an inline reentrancy mutex, not a lifecycle flag, and is
     excluded from this rule's flag collection.
  5. REINITIALIZATION (HIGH)                     an initialize/init/setup function
     with no initializer guard, callable twice to seize config.

Standard-library only. Read-only. No network.
"""

from __future__ import annotations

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
from dataclasses import dataclass
from pathlib import Path
from typing import Any


DETECTOR = "nft-mint-sale-lifecycle-audit"
VULN_CLASS = "nft-mint-sale-lifecycle"

COMMENT_OR_STRING_RE = re.compile(
    r"//.*?$|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.M,
)
FUNC_RE = re.compile(r"\bfunction\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)

MINT_NAME_RE = re.compile(
    r"^(?:mint|batchMint|mintBatch|safeMint|publicMint|mintTo|airdrop|airdropMint|"
    r"batchMintTo|mintMany|reserveMint|claim|purchase|buy)$",
    re.I,
)
MINT_PRIMITIVE_RE = re.compile(
    r"\b(?:_safeMint|_mint|_mintBatch|_mintShares|_safeMintBatch)\s*\(",
)

PRIVILEGED_NAME_RE = re.compile(
    r"^(?:set[A-Z]\w*|withdraw\w*|close\w*|finalize\w*|rescue\w*|sweep\w*|pause|"
    r"unpause|updateBaseURI|updateConfig|configure\w*|setPrice|setSupply|reveal\w*|"
    r"toggle\w*|updatePrice|updateSupply)$",
)

INIT_NAMES = frozenset({"initialize", "init", "setup", "reinitialize", "initialise", "__init"})

# Supply-cap constant/state names for the archetype. Curated so a per-tx BATCH limit
# (MAX_BATCH_MINT) is NOT mistaken for a total-supply cap.
SUPPLY_CAP_RE = re.compile(
    r"\b(?:MAX_SUPPLY|MAXSUPPLY|SUPPLY_CAP|MAX_TOKENS|MAX_NFT_SUPPLY|MAX_TOTAL_SUPPLY|"
    r"TOTAL_CAP|maxSupply|supplyCap|_maxSupply|MAX_[A-Z]*SUPPLY[A-Z_]*)\b",
)
# The running-supply side of a cap guard.
SUPPLY_TERM_RE = re.compile(
    r"\b(?:totalSupply\s*\(\s*\)|totalSupply|totalMinted|_totalMinted|minted|_minted|"
    r"numMinted|_numMinted|supply|_tokenIdCounter|nextTokenId|_nextTokenId|_nextId|_currentIndex)\b",
)
PRICE_CONST_RE = re.compile(
    r"\b(?:MINT_FEE|MINT_PRICE|MINT_COST|SALE_PRICE|PRICE|COST|mintPrice|mintFee|"
    r"_price|_mintFee|salePrice|unitPrice|PRICE_PER_TOKEN|pricePerToken)\b",
)

# Rule 3 (v1 name-credit heuristic): tokens in the modifiers region that are NOT
# modifiers. Anything else in that region (after stripping override(...) and
# returns(...)) is treated as a modifier invocation and credits guard status.
NON_MODIFIER_TOKENS = frozenset({
    "public", "external", "internal", "private", "view", "pure", "payable",
    "virtual", "override", "returns", "memory", "calldata", "storage", "constant",
})
OVERRIDE_OR_RETURNS_LIST_RE = re.compile(r"\b(?:override|returns)\s*\([^)]*\)")
IDENTIFIER_RE = re.compile(r"\b([A-Za-z_]\w*)\b")

INITIALIZER_MOD_RE = re.compile(r"\b(?:initializer|reinitializer)\b")
INIT_GUARD_RE = re.compile(
    r"require\s*\(\s*!\s*[A-Za-z_]\w*|"
    r"require\s*\(\s*[A-Za-z_]*[Ii]nit\w*\s*==\s*false|"
    r"require\s*\(\s*!\s*_?initialized",
)

# NOTE: `revealed` is deliberately ABSENT: it is a metadata flag, not a sale gate
# (a pre-reveal drop whose mint ignores `revealed` is normal, not a finding).
LIFECYCLE_FLAG_RE = re.compile(
    r"^(?:closed|finalized|paused|saleClosed|mintClosed|isClosed|isFinalized|isPaused|"
    r"locked|sealed|isSealed|isLocked|ended|frozen|saleActive|mintActive|saleOpen|"
    r"mintOpen|saleLive|mintLive|live|isOpen|isActive)$",
)
# Genuinely-one-way lifecycle flags: close/finalize/seal/lock style that a correct
# contract only ever moves in ONE direction. The flip-back rule (sub-case B) fires
# ONLY on these. The pause class (paused/pause/unpause/whenNotPaused) is INTENTIONALLY
# reversible and is excluded here so setPaused(bool)/unpause is never a finding, while
# `paused` stays a recognized *gate* for the mint-not-gated rule (sub-case A).
ONE_WAY_FLAG_RE = re.compile(
    r"^(?:closed|finalized|sealed|locked|ended|frozen|saleClosed|mintClosed|"
    r"isClosed|isFinalized|isSealed|isLocked)$",
)
PAUSE_FLAG_RE = re.compile(r"^(?:paused|pause|unpaused|isPaused)$", re.I)
# A modifier definition: `modifier name(...) { ... }`.
MODIFIER_DEF_RE = re.compile(r"\bmodifier\s+([A-Za-z_]\w*)\s*(?:\([^)]*\))?\s*\{")
BOOL_DECL_RE = re.compile(r"\bbool\s+(?:public\s+|private\s+|internal\s+|constant\s+)*([A-Za-z_]\w*)")

FOR_COND_LT_RE = re.compile(r"<\s*([A-Za-z_][\w.]*(?:\[[^\]]*\])?(?:\.length)?)")
AMOUNT_WORD_RE = re.compile(r"\b(?:amount|quantity|qty|count|num|numTokens|amounts|recipients)\b", re.I)
REQUIRE_CALL_RE = re.compile(r"\brequire\s*\((?P<args>[^;{}]*)\)", re.S)

EXCLUDED_DIRS = {".git", "node_modules", "out", "cache", "artifacts", "broadcast", "coverage", "lib"}
EXCLUDED_FILE_RE = re.compile(
    r"(?:manifest|lockfile|package-lock|yarn-lock|hash[-_]?manifest|checksums?|hashes?)",
    re.I,
)


@dataclass(frozen=True)
class FunctionBlock:
    name: str
    start: int
    body_start: int
    end: int
    header: str
    modifiers_region: str
    body: str

    @property
    def is_public_or_external(self) -> bool:
        return bool(re.search(r"\b(?:public|external)\b", self.modifiers_region))

    @property
    def is_view(self) -> bool:
        return bool(re.search(r"\b(?:view|pure)\b", self.modifiers_region))

    @property
    def is_payable(self) -> bool:
        return bool(re.search(r"\bpayable\b", self.modifiers_region))


def blank_preserving_newlines(match: re.Match[str]) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group(0))


def strip_comments_and_strings(text: str) -> str:
    return COMMENT_OR_STRING_RE.sub(blank_preserving_newlines, text)


def line_for(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def compact(text: str, limit: int = 360) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def find_matching_pair(text: str, open_index: int, open_char: str, close_char: str) -> int:
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == open_char:
            depth += 1
        elif char == close_char:
            depth -= 1
            if depth == 0:
                return index
    return -1


def extract_functions(code: str) -> list[FunctionBlock]:
    functions: list[FunctionBlock] = []
    for match in FUNC_RE.finditer(code):
        param_open = code.find("(", match.end() - 1)
        if param_open == -1:
            continue
        param_close = find_matching_pair(code, param_open, "(", ")")
        if param_close == -1:
            continue
        brace = code.find("{", param_close)
        semicolon = code.find(";", param_close)
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue  # interface/abstract declaration, no body
        end = find_matching_pair(code, brace, "{", "}")
        if end == -1:
            continue
        functions.append(
            FunctionBlock(
                name=match.group("name"),
                start=match.start(),
                body_start=brace + 1,
                end=end,
                header=code[match.start():brace],
                modifiers_region=code[param_close + 1:brace],
                body=code[brace + 1:end],
            )
        )
    return functions


def require_args(function: FunctionBlock) -> list[str]:
    return [m.group("args") for m in REQUIRE_CALL_RE.finditer(function.body)]


def carries_any_modifier(function: FunctionBlock) -> bool:
    """v1 name-credit heuristic, part 1: does the function carry ANY modifier?

    The modifiers region (between the parameter list's `)` and the body `{`) holds
    visibility, mutability, virtual/override, returns(...), and modifier invocations.
    After stripping `override(...)` and `returns(...)` lists, ANY identifier that is
    not a known non-modifier keyword is treated as a modifier invocation and credits
    guard status. This deliberately credits non-auth modifiers (nonReentrant,
    whenNotPaused) and even decoy no-op modifiers: the rule fails toward
    UNDER-flagging by design (see README.md, What it does not catch).
    """
    cleaned = OVERRIDE_OR_RETURNS_LIST_RE.sub(" ", function.modifiers_region)
    for match in IDENTIFIER_RE.finditer(cleaned):
        if match.group(1) not in NON_MODIFIER_TOKENS:
            return True
    return False


SENDER_ALIAS_DECL_RE = re.compile(
    r"\baddress\s+(?:payable\s+)?([A-Za-z_]\w*)\s*=\s*msg\s*\.\s*sender\s*;"
)


def if_revert_conditions(function: FunctionBlock) -> list[str]:
    """Condition text of every if(...) whose guarded statement/block reverts
    (modern custom-error style: `if (cond) revert Err();`, statement or block)."""
    conditions: list[str] = []
    body = function.body
    for m in re.finditer(r"\bif\s*\(", body):
        popen = body.find("(", m.start())
        pclose = find_matching_pair(body, popen, "(", ")")
        if pclose == -1:
            continue
        condition = body[popen:pclose + 1]
        tail = body[pclose + 1:]
        stripped = tail.lstrip()
        if stripped.startswith("{"):
            bopen = pclose + 1 + (len(tail) - len(stripped))
            bclose = find_matching_pair(body, bopen, "{", "}")
            block = body[bopen:bclose + 1] if bclose != -1 else body[bopen:]
            if re.search(r"\brevert\b", block):
                conditions.append(condition)
        else:
            stmt_end = body.find(";", pclose)
            stmt = body[pclose + 1:stmt_end if stmt_end != -1 else len(body)]
            if re.search(r"\brevert\b", stmt):
                conditions.append(condition)
    return conditions


def sender_credit_re(function: FunctionBlock) -> re.Pattern[str]:
    """Regex matching any expression credited as 'the caller' inside this function:
    msg.sender itself, _msgSender() (OZ Context / ERC-2771 style), and one-hop
    local aliases declared in the same body (`address <var> = msg.sender;`)."""
    parts = [r"msg\s*\.\s*sender", r"\b_msgSender\s*\(\s*\)"]
    for m in SENDER_ALIAS_DECL_RE.finditer(function.body):
        parts.append(rf"\b{re.escape(m.group(1))}\b")
    return re.compile("|".join(parts))


def has_msg_sender_check(function: FunctionBlock) -> bool:
    """v1 name-credit heuristic, part 2: any caller-based require or if-revert
    check in the body credits guard status. Credited caller expressions are
    msg.sender, _msgSender(), and one-hop local aliases of msg.sender. Mere USE
    of msg.sender (e.g. as a transfer target or event argument) does not count --
    the credited expression must appear inside a require(...) argument list or
    inside an if(...) condition whose statement/block reverts."""
    credit = sender_credit_re(function)
    for args in require_args(function):
        if credit.search(args):
            return True
    for condition in if_revert_conditions(function):
        if credit.search(condition):
            return True
    return False


def is_mint_path(function: FunctionBlock) -> bool:
    if not function.is_public_or_external:
        return False
    if function.is_view:
        return False
    if MINT_NAME_RE.search(function.name):
        return True
    return bool(MINT_PRIMITIVE_RE.search(function.body))


def mints_variable_quantity(function: FunctionBlock) -> tuple[bool, str | None]:
    """Return (mints_multiple, quantity_term). Loop bound preferred; else non-literal
    second arg of a mint primitive call."""
    if not MINT_PRIMITIVE_RE.search(function.body):
        return (False, None)
    for loop in re.finditer(r"\bfor\s*\(", function.body):
        paren = function.body.find("(", loop.start())
        close = find_matching_pair(function.body, paren, "(", ")")
        if close == -1:
            continue
        cond = function.body[paren:close]
        m = FOR_COND_LT_RE.search(cond)
        if m:
            return (True, m.group(1))
    # direct _mint(to, amountExpr) with a non-literal amount
    for call in re.finditer(r"\b_(?:safe)?[Mm]int(?:Shares)?\s*\(", function.body):
        popen = function.body.find("(", call.start())
        pclose = find_matching_pair(function.body, popen, "(", ")")
        if pclose == -1:
            continue
        args = function.body[popen + 1:pclose].split(",")
        if len(args) >= 2:
            amt = args[-1].strip()
            if amt and not re.fullmatch(r"\d+", amt):
                return (True, amt)
    return (False, None)


def collect_lifecycle_flags(code: str) -> list[str]:
    flags: list[str] = []
    for m in BOOL_DECL_RE.finditer(code):
        name = m.group(1)
        if LIFECYCLE_FLAG_RE.match(name):
            flags.append(name)
    return sorted(set(flags))


def exclude_inline_mutexes(flags: list[str], functions: list["FunctionBlock"]) -> list[str]:
    """Approved carve-out: a bool flag that is BOTH set (`flag = true`) and
    cleared (`flag = false`) within the SAME function body is an inline
    reentrancy mutex (`require(!locked); locked = true; ...; locked = false;`),
    not a lifecycle flag. Exclude it from rule 4's flag collection entirely."""
    kept: list[str] = []
    for flag in flags:
        name = re.escape(flag)
        is_mutex = any(
            re.search(rf"\b{name}\s*=\s*true\b", fn.body)
            and re.search(rf"\b{name}\s*=\s*false\b", fn.body)
            for fn in functions
        )
        if not is_mutex:
            kept.append(flag)
    return kept


def extract_modifiers(code: str) -> dict[str, str]:
    """Map in-file modifier NAME -> its resolved body (comment/string-stripped code)."""
    registry: dict[str, str] = {}
    for m in MODIFIER_DEF_RE.finditer(code):
        brace = code.find("{", m.end() - 1)
        if brace == -1:
            continue
        end = find_matching_pair(code, brace, "{", "}")
        if end == -1:
            continue
        registry[m.group(1)] = code[brace + 1:end]
    return registry


def modifiers_applied(function: FunctionBlock, registry: dict[str, str]) -> list[str]:
    """In-file modifier names carried by this function (resolvable definitions only)."""
    applied: list[str] = []
    for name in registry:
        if re.search(rf"\b{re.escape(name)}\b", function.modifiers_region):
            applied.append(name)
    return applied


# ---- Detector 1: SUPPLY-CAP-BYPASS -----------------------------------------


def detect_supply_cap(function: FunctionBlock, code_has_cap: bool) -> tuple[bool, str] | None:
    if not code_has_cap:
        return None
    if not is_mint_path(function):
        return None
    mints_many, qty = mints_variable_quantity(function)
    if not mints_many:
        return None
    cap_requires = [a for a in require_args(function)
                    if SUPPLY_CAP_RE.search(a) and SUPPLY_TERM_RE.search(a)]
    for args in cap_requires:
        if "+" not in args:
            continue
        if qty and (qty in args or qty.split(".")[0] in args):
            return None  # fully covered
        if AMOUNT_WORD_RE.search(args):
            return None  # covered by an amount term added to supply
    if cap_requires:
        return (True, "off-by-one: cap checked against supply without adding the minted quantity")
    return (True, "missing: variable-quantity mint with no totalSupply()+quantity <= MAX_SUPPLY guard")


# ---- Detector 2: MINT-PAYMENT-BYPASS ---------------------------------------


def detect_payment_bypass(function: FunctionBlock, code_has_price: bool) -> bool:
    """A payment check credits in require(...) form AND in the modern custom-error
    if-revert form (`if (msg.value != MINT_PRICE * quantity) revert WrongPayment();`),
    mirroring the caller-check crediting of rule 3."""
    if not code_has_price:
        return False
    if not is_mint_path(function):
        return False
    if not function.is_payable:
        return False
    for text in require_args(function) + if_revert_conditions(function):
        if "msg.value" in text and (PRICE_CONST_RE.search(text) or re.search(r"\bprice\b", text, re.I)):
            return False
    return True


# ---- Detector 3: PRIVILEGED-FN-MISSING-ACCESS-CONTROL ----------------------


def detect_missing_access_control(function: FunctionBlock) -> bool:
    """v1 DISCLOSED NAME-CREDIT HEURISTIC (fails toward under-flagging).

    A privileged-looking public/external state-changing function is credited as
    GUARDED if it carries ANY modifier (auth or not) OR any caller-based
    require/if-revert check in its body (msg.sender, _msgSender(), or a one-hop
    local alias `address caller = msg.sender;`). The rule fires ONLY when the
    function has no modifier at all AND no caller check at all. Credited styles
    include modifiers of any name, `if (msg.sender != owner) revert NotOwner();`,
    helper-variable guards, and _msgSender() guards; residual over-flag risk
    remains on multi-hop aliasing and guards hidden entirely behind opaque
    internal helper CALLS, at the disclosed cost of also missing a deliberately
    deceptive no-op modifier (see README.md, What it does not catch)."""
    if function.name in INIT_NAMES:
        return False  # handled by detector 5
    if not PRIVILEGED_NAME_RE.search(function.name):
        return False
    if not function.is_public_or_external:
        return False
    if function.is_view:
        return False
    if carries_any_modifier(function):
        return False
    if has_msg_sender_check(function):
        return False
    return True


# ---- Detector 4: ONE-WAY-LIFECYCLE-NOT-GUARDED -----------------------------


def detect_lifecycle_mint_ungated(function: FunctionBlock, flags: list[str],
                                  modifier_registry: dict[str, str] | None = None) -> bool:
    if not flags:
        return False
    if not is_mint_path(function):
        return False
    applied = modifiers_applied(function, modifier_registry) if modifier_registry else []
    applied_bodies = " ".join((modifier_registry or {}).get(name, "") for name in applied)
    for flag in flags:
        # (a) the mint body itself references the gate.
        if re.search(rf"\b{re.escape(flag)}\b", function.body):
            return False
        # (b) FP1: a modifier the mint carries checks the gate in its resolved body
        # (e.g. whenNotPaused -> require(!paused)), the common OZ Pausable pattern.
        if applied_bodies and re.search(rf"\b{re.escape(flag)}\b", applied_bodies):
            return False
        # (c) FP1: a modifier whose NAME references the lifecycle flag
        # (whenNotPaused references `paused`).
        for name in applied:
            if flag.lower() in name.lower():
                return False
    return True


def detect_lifecycle_flip_back(function: FunctionBlock, flags: list[str], code: str) -> str | None:
    for flag in flags:
        # FP2: the flip-back rule applies ONLY to genuinely-one-way flags. The pause
        # class is intentionally reversible (setPaused/unpause is not a finding).
        if not ONE_WAY_FLAG_RE.match(flag) or PAUSE_FLAG_RE.match(flag):
            continue
        name = re.escape(flag)
        sets_false = re.search(rf"\b{name}\s*=\s*false\b", function.body)
        sets_param = re.search(rf"\b{name}\s*=\s*(?!true\b|false\b)[A-Za-z_]\w*\s*;", function.body)
        code_sets_true = re.search(rf"\b{name}\s*=\s*true\b", code)
        if sets_param:
            return f"lifecycle flag '{flag}' assigned from a parameter (reopenable)"
        if sets_false and code_sets_true:
            return f"lifecycle flag '{flag}' can be set back to false after being finalized"
    return None


# ---- Detector 5: REINITIALIZATION ------------------------------------------


def detect_reinitialization(function: FunctionBlock) -> bool:
    if function.name not in INIT_NAMES:
        return False
    if not function.is_public_or_external:
        return False
    if INITIALIZER_MOD_RE.search(function.modifiers_region):
        return False
    if INIT_GUARD_RE.search(function.body):
        return False
    return True


# ---- Finding assembly ------------------------------------------------------


def make_finding(
    path: Path,
    raw_text: str,
    offset: int,
    severity: str,
    title: str,
    function: FunctionBlock,
    evidence: str,
    rule: str,
    extra: dict[str, Any] | None = None,
    index: int = 0,
) -> dict[str, Any]:
    finding = {
        "id": f"NFT-LIFECYCLE-{index:03d}",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "rule": rule,
        "severity": severity,
        "title": title,
        "file": str(path),
        "line": line_for(raw_text, offset),
        "function": function.name,
        "evidence": compact(evidence),
    }
    if extra:
        finding.update(extra)
    return finding


def scan_file(path: Path) -> list[dict[str, Any]]:
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    code = strip_comments_and_strings(raw_text)
    findings: list[dict[str, Any]] = []

    code_has_cap = bool(SUPPLY_CAP_RE.search(code))
    code_has_price = bool(PRICE_CONST_RE.search(code))
    modifier_registry = extract_modifiers(code)
    functions = extract_functions(code)
    flags = exclude_inline_mutexes(collect_lifecycle_flags(code), functions)

    def add(offset: int, severity: str, title: str, fn: FunctionBlock, evidence: str, rule: str,
            extra: dict[str, Any] | None = None) -> None:
        findings.append(make_finding(path, raw_text, offset, severity, title, fn, evidence, rule,
                                     extra, len(findings) + 1))

    for function in functions:
        # 1. SUPPLY-CAP-BYPASS
        cap = detect_supply_cap(function, code_has_cap)
        if cap:
            _, why = cap
            add(function.start, "HIGH",
                "Supply-cap bypass: variable-quantity mint not fully bounded by MAX_SUPPLY",
                function, why, "SUPPLY-CAP-BYPASS", {"variant": why.split(":")[0]})

        # 2. MINT-PAYMENT-BYPASS
        if detect_payment_bypass(function, code_has_price):
            add(function.start, "HIGH",
                "Mint-payment bypass: payable mint does not tie msg.value to price*quantity",
                function, function.header, "MINT-PAYMENT-BYPASS")

        # 3. PRIVILEGED-FN-MISSING-ACCESS-CONTROL (v1 name-credit heuristic).
        # ADVISORY review prompt by design: the detector could not RECOGNIZE a
        # guard on this privileged function -- verify manually. Unrecognized
        # phrasings (if/else-revert, assert-based, multi-hop alias, opaque
        # internal helper) are known recognition gaps, not proven vulnerabilities.
        if detect_missing_access_control(function):
            add(function.start, "INFO",
                "Review prompt: no guard recognized on privileged function -- "
                "verify manually (unrecognized guard phrasings are known "
                "recognition gaps, not proven vulnerabilities)",
                function, function.header, "PRIVILEGED-FN-MISSING-ACCESS-CONTROL")

        # 4. ONE-WAY-LIFECYCLE-NOT-GUARDED (flag heuristic -> ADVISORY review
        # prompts by design, same framing as rule 3).
        if detect_lifecycle_mint_ungated(function, flags, modifier_registry):
            add(function.start, "INFO",
                "Review prompt: no reference to the closed/finalized/paused "
                "flag recognized in this mint path -- verify gating manually "
                "(flag heuristic; not a proven vulnerability)",
                function, function.header, "ONE-WAY-LIFECYCLE-NOT-GUARDED",
                {"flags": flags, "subcase": "mint-not-gated"})
        flip = detect_lifecycle_flip_back(function, flags, code)
        if flip:
            add(function.start, "INFO",
                "Review prompt: finalize/close flag appears reopenable -- "
                "verify the one-way intent manually (flag heuristic; not a "
                "proven vulnerability)",
                function, flip, "ONE-WAY-LIFECYCLE-NOT-GUARDED",
                {"subcase": "flag-reopenable"})

        # 5. REINITIALIZATION
        if detect_reinitialization(function):
            add(function.start, "HIGH",
                "Reinitialization: initialize/setup function lacks an initializer guard",
                function, function.header, "REINITIALIZATION")

    return findings


def is_source_file(path: Path) -> bool:
    if path.suffix != ".sol":
        return False
    return not bool(EXCLUDED_FILE_RE.search(path.name))


def iter_solidity_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if is_source_file(target) else []
    files: list[Path] = []
    for root, dirs, names in os.walk(target):
        dirs[:] = [name for name in dirs if name not in EXCLUDED_DIRS]
        for name in names:
            candidate = Path(root) / name
            if is_source_file(candidate):
                files.append(candidate)
    return sorted(files)


def severity_summary(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for finding in findings:
        severity = str(finding.get("severity", "")).upper()
        if severity in counts:
            counts[severity] += 1
    return counts


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="NFT mint/sale/lot lifecycle detector")
    parser.add_argument("target", nargs="?", help="Solidity .sol file to scan")
    parser.add_argument("--repo", help="Repository or directory to scan recursively for .sol files")
    args = parser.parse_args(argv)
    if bool(args.target) == bool(args.repo):
        parser.error("provide exactly one positional <path.sol> or --repo DIR")
    return args


def emit_result(target: Path, typed_target: str, mode: str, findings: list[dict[str, Any]], files_scanned: int,
                errors: list[str]) -> int:
    result: dict[str, Any] = {
        "schema": "openwatch.findings.v1",
        "detector": DETECTOR,
        "vuln_class": VULN_CLASS,
        "target": str(target),
        "mode": mode,
        "files_scanned": files_scanned,
        "status": "error" if errors else ("review-needed" if findings else "pass"),
        "summary": {
            "findings": len(findings),
            "by_severity": severity_summary(findings),
        },
        "findings": findings,
        "errors": errors,
    }
    print(json.dumps(display_paths(result, target, typed_target), indent=2, sort_keys=True))
    return 0 if not errors else 2


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    mode = "repo" if args.repo else "file"
    target_arg = args.repo if args.repo else args.target
    target = Path(str(target_arg)).expanduser().resolve()

    if not target.exists():
        return emit_result(target, str(target_arg), mode, [], 0, [f"target does not exist: {target}"])

    files = iter_solidity_files(target)
    findings: list[dict[str, Any]] = []
    errors: list[str] = [] if files else ["no Solidity files found"]
    for file_path in files:
        try:
            findings.extend(scan_file(file_path))
        except OSError as exc:
            errors.append(f"{file_path}: {exc}")

    return emit_result(target, str(target_arg), mode, findings, len(files), errors)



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
