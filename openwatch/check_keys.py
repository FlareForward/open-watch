"""Check whether one person can change a contract tonight."""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import sys
from typing import Any, Callable, Dict, List, Optional, Tuple
import urllib.parse
import urllib.request

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from openwatch import __version__
    from openwatch.chains import CHAINS
    from openwatch.receipt import Answer, Code, Control, ReadAt, Receipt, Subject, Tool
    from openwatch.rpc import Rpc, RpcError
else:
    from . import __version__
    from .chains import CHAINS
    from .receipt import Answer, Code, Control, ReadAt, Receipt, Subject, Tool
    from .rpc import Rpc, RpcError


ADDRESS_RE = re.compile(r"^0x[0-9a-f]{40}$")

# These EIP-1967 slots are public standards. They are hardcoded because the
# Python standard library does not provide keccak.
EIP1967_IMPLEMENTATION_SLOT = (
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"  # EIP-1967 SLOT
)
EIP1967_ADMIN_SLOT = (
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"  # EIP-1967 SLOT
)
EIP1967_BEACON_SLOT = (
    "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"  # EIP-1967 SLOT
)
ZEPPELINOS_IMPLEMENTATION_SLOT = (
    "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3"  # PUBLIC PROXY SLOT
)
ZEPPELINOS_ADMIN_SLOT = (
    "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b"  # PUBLIC PROXY SLOT
)

# Public Safe deployments read on Flare on Dec 21 2026. To add a version,
# verify the official deployments, hash the proxy and singleton runtime bytes
# with _sha256_hex, then add the pins here and to the leak scanner allowlists.
SAFE_PROXY_HASHES = {
    "5b8bff324e02136edb0775bd77aa0fe773c1e23092305fe63f50a9e92f5b8faf",  # 1.3.0
    "a8a0fbd3cdf49e751346664e01b529a58322a814cf8df8d85deb20e63bd6415e",  # 1.4.1
    "65cedaa2f11564271df8dc0c105817ad693d119253dd50eb8ca2b232e97f7b7f",  # 1.5.0
}
SAFE_SINGLETONS = {
    "0xd9db270c1b5e3bd161e8c8503c55ceabee709552": (  # 1.3.0 Safe
        "2c242392114e17787f9b23e6cbbab269d734c5483753277932545332f4d77afb"
    ),
    "0x3e5c63644e683549055b9be8653de26e0b4cd36e": (  # 1.3.0 SafeL2
        "382183ad763afbcc7f7728a6dbd6fd51b46843b0e1ebdc33a0def6e7939f4aa2"
    ),
    "0x41675c099f32341bf84bfc5382af534df5c7461a": (  # 1.4.1 Safe
        "79756c276443953adde61bbc2bfa134c03b35cf45181dab9d4f9503df22f45c8"
    ),
    "0x29fcb43b46531bca003ddc8fcb67ffe91900c762": (  # 1.4.1 SafeL2
        "c44b4d05d68c38405960653358247a004d6cf74c9ee508c250b7999f1aa8d524"
    ),
    "0xedd160febbd92e350d4d398fb636302fccd67c7e": (  # 1.5.0 Safe
        "d0e4c02941ed62451756b19546f44c928cba43d509e64db0b5fd44487cb89df4"
    ),
}

ADMIN = "0xf851a440"
IMPLEMENTATION = "0x5c60da1b"
PENDING_ADMIN = "0x26782247"
PENDING_OWNER = "0xe30c3978"
PROXIABLE_UUID = "0x52d1902d"
OWNER = "0x8da5cb5b"
GET_THRESHOLD = "0xe75235b8"
GET_OWNERS = "0xa0e67e2b"
GET_MODULES_PAGINATED = "0xcc2f8452"
GET_MODULES = "0xb2494df3"
GET_MIN_DELAY = "0xf27a0c92"
DELAY = "0x6a42b8f8"
GET_DELAY = "0xcebc9a82"
MINIMUM_DELAY = "0xb1b43ae5"
UPGRADE_DELAY = "0x7e48d4ea"
UPGRADE_DELAY_CONSTANT = "0x47fe8b1d"
ROLE_MEMBER_COUNT = "0xca15c873"
MAX_DELAY_SECONDS = 315360000

MINIMAL_PREFIX = "363d3d373d3d3d363d73"
MINIMAL_SUFFIX = "5af43d82803e903d91602b57fd5bf3"

RED_SENTENCE = (
    "Yes. One wallet key can replace this contract in a single transaction, "
    "with no waiting period."
)
UNKNOWN_SENTENCE = (
    "Maybe. This contract can be replaced, and this tool could not tell who controls it. "
    "Treat it as if one key can."
)
UNRECOGNIZED_SENTENCE = (
    "Maybe. This contract hands calls to other code and this tool could not tell who "
    "controls that. Treat it as if one key can change it."
)
PENDING_ADMIN_SENTENCE = (
    "Yes. A pending admin change hands control to one wallet key with no waiting period."
)
ZERO_DELAY_SENTENCE = (
    "Yes. The timelock in front of this contract has no waiting period."
)
ONE_OF_MANY_SENTENCE = (
    "Yes. One signer of this multisig can replace this contract alone, "
    "with no waiting period."
)
GRAY_SENTENCE = "Could not read the chain right now. Blindness is not all-clear."
NO_UPGRADE_SENTENCE = (
    "No. This contract has no upgrade path. Its code cannot be replaced."
)
BEACON_SENTENCE = (
    "This is a beacon: whoever controls it can change the code of every contract "
    "that points at it."
)
RED_FIX = "Put a timelock or a multisig in front of the admin key."
ZERO_DELAY_FIX = "Set a waiting period of at least one day on the timelock."
UNKNOWN_FIX = (
    "Publish who controls the upgrade path, or put it behind a timelock this tool can read."
)


ExplorerTransport = Callable[[str], Dict[str, Any]]


class NoContractCodeError(Exception):
    """The checked address has no contract code at the pinned block."""


@dataclass(frozen=True)
class CheckResult:
    receipt: Receipt
    role_member_count: Optional[int] = None


@dataclass(frozen=True)
class ProxyInfo:
    is_proxy: bool
    kind: str
    implementation: Optional[str]
    admin: Optional[str]
    control_start: Optional[str]
    pending: Optional[str]
    proxy_code: str
    no_upgrade_path: bool = False
    secondary_control_start: Optional[str] = None
    has_secondary_control: bool = False
    beacon: Optional[str] = None
    reported_kind: Optional[str] = None


@dataclass(frozen=True)
class ControlAssessment:
    path: List[str]
    controller: Optional[str]
    kind: str
    signers_required: Optional[int]
    signers_total: Optional[int]
    delay_seconds: Optional[int]
    answer: Answer


def _hex_bytes(value: str, label: str) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise RpcError(f"The chain returned unreadable {label}.")
    body = value[2:]
    if len(body) % 2:
        raise RpcError(f"The chain returned unreadable {label}.")
    try:
        return bytes.fromhex(body)
    except ValueError:
        raise RpcError(f"The chain returned unreadable {label}.") from None


def _sha256_hex(value: str, label: str) -> str:
    # Code fingerprints use sha256 because the standard library has no keccak.
    return hashlib.sha256(_hex_bytes(value, label)).hexdigest()


def _word_address(value: str) -> Optional[str]:
    raw = _hex_bytes(value, "address data")
    if len(raw) != 32 or any(raw[:12]):
        return None
    address = "0x" + raw[-20:].hex()
    return None if int(address[2:], 16) == 0 else address


def _word_number(value: str) -> Optional[int]:
    raw = _hex_bytes(value, "number data")
    if len(raw) != 32:
        return None
    return int.from_bytes(raw, "big")


def _owners_count(value: str) -> Optional[int]:
    raw = _hex_bytes(value, "owner data")
    if len(raw) < 64:
        return None
    offset = int.from_bytes(raw[:32], "big")
    if offset + 32 > len(raw):
        return None
    count = int.from_bytes(raw[offset : offset + 32], "big")
    if offset + 32 + count * 32 > len(raw):
        return None
    return count


def _call_or_revert(rpc: Rpc, address: str, data: str) -> Optional[str]:
    try:
        return rpc.eth_call(address, data)
    except RpcError as error:
        reverted_data = (
            isinstance(error.data, str)
            and (
                error.data.startswith("Reverted")
                or error.data.startswith("0x08c379a0")
            )
        )
        if (
            error.code in (3, -32015)
            or "revert" in error.message.lower()
            or reverted_data
        ):
            return None
        raise


def _try_call(rpc: Rpc, address: str, data: str) -> Optional[str]:
    value = _call_or_revert(rpc, address, data)
    if value is None or value == "0x":
        return None
    _hex_bytes(value, "call data")
    return value


def _upgrade_delay(rpc: Rpc, address: str) -> Optional[int]:
    value = _call_or_revert(rpc, address, UPGRADE_DELAY)
    if value is None:
        value = _call_or_revert(rpc, address, UPGRADE_DELAY_CONSTANT)
    if value is None or not re.fullmatch(r"0x[0-9a-fA-F]{64}", value):
        return None
    seconds = int(value, 16)
    return seconds if seconds <= MAX_DELAY_SECONDS else None


def _try_address(rpc: Rpc, address: str, selector: str) -> Optional[str]:
    value = _try_call(rpc, address, selector)
    if value is None:
        return None
    return _word_address(value)


def _storage_address(value: str) -> Optional[str]:
    try:
        raw = _hex_bytes(value, "contract storage")
    except RpcError:
        raise RpcError("The chain returned unreadable contract storage.") from None
    if len(raw) != 32:
        raise RpcError("The chain returned unreadable contract storage.")
    address = "0x" + raw[-20:].hex()
    return None if int(address[2:], 16) == 0 else address


def _minimal_implementation(code: str) -> Optional[str]:
    body = code[2:].lower() if isinstance(code, str) and code.startswith("0x") else ""
    expected_length = len(MINIMAL_PREFIX) + 40 + len(MINIMAL_SUFFIX)
    if len(body) != expected_length:
        return None
    if not body.startswith(MINIMAL_PREFIX) or not body.endswith(MINIMAL_SUFFIX):
        return None
    implementation = "0x" + body[len(MINIMAL_PREFIX) : len(MINIMAL_PREFIX) + 40]
    return implementation if ADDRESS_RE.fullmatch(implementation) else None


def _is_delegated_eoa(code: str) -> bool:
    raw = _hex_bytes(code, "contract code")
    return len(raw) == 23 and raw.startswith(b"\xef\x01\x00")


METADATA_KEYS = {"ipfs", "bzzr0", "bzzr1", "solc", "experimental"}


def _cbor_text(raw: bytes, offset: int) -> Tuple[Optional[str], int]:
    if offset >= len(raw):
        return None, offset
    header = raw[offset]
    offset += 1
    if 0x60 <= header <= 0x77:
        length = header - 0x60
    elif header == 0x78 and offset < len(raw):
        length = raw[offset]
        offset += 1
    else:
        return None, offset
    end = offset + length
    if end > len(raw):
        return None, offset
    try:
        return raw[offset:end].decode("utf-8"), end
    except UnicodeDecodeError:
        return None, offset


def _skip_cbor_value(raw: bytes, offset: int) -> Optional[int]:
    if offset >= len(raw):
        return None
    header = raw[offset]
    offset += 1
    if 0x40 <= header <= 0x57:
        length = header - 0x40
    elif header == 0x58 and offset < len(raw):
        length = raw[offset]
        offset += 1
    elif 0x60 <= header <= 0x77:
        length = header - 0x60
    elif header == 0x78 and offset < len(raw):
        length = raw[offset]
        offset += 1
    elif header in (0xF4, 0xF5):
        return offset
    else:
        return None
    end = offset + length
    return end if end <= len(raw) else None


def _is_solidity_metadata(raw: bytes) -> bool:
    if not raw or raw[0] not in (0xA1, 0xA2, 0xA3):
        return False
    item_count = raw[0] - 0xA0
    offset = 1
    for _ in range(item_count):
        key, offset = _cbor_text(raw, offset)
        if key not in METADATA_KEYS:
            return False
        next_offset = _skip_cbor_value(raw, offset)
        if next_offset is None:
            return False
        offset = next_offset
    return offset == len(raw)


TERMINAL_OPCODES = {0x00, 0x56, 0xF3, 0xFD, 0xFE, 0xFF}


def _metadata_follows_terminal_instruction(raw: bytes, metadata_start: int) -> bool:
    """Return whether linear decoding ends safely at the metadata boundary."""
    offset = 0
    previous_opcode: Optional[int] = None
    while offset < metadata_start:
        opcode = raw[offset]
        previous_opcode = opcode
        if 0x60 <= opcode <= 0x7F:
            next_offset = offset + 2 + (opcode - 0x60)
        else:
            next_offset = offset + 1
        if next_offset > metadata_start:
            return False
        offset = next_offset
    return offset == metadata_start and previous_opcode in TERMINAL_OPCODES


def _copy_range(raw: bytes, recent: deque[int]) -> Optional[Tuple[int, int]]:
    """Replay up to eight instructions. Only PUSH values are known."""
    stack: List[Optional[int]] = []
    for pc in recent:
        op = raw[pc]
        if 0x5F <= op <= 0x7F:  # PUSH0 through PUSH32
            stack.append(int.from_bytes(raw[pc + 1 : pc + 1 + op - 0x5F], "big"))
        elif 0x80 <= op <= 0x8F:  # DUP
            depth = op - 0x7F
            stack.append(stack[-depth] if depth <= len(stack) else None)
        elif 0x90 <= op <= 0x9F:  # SWAP
            depth = op - 0x8F
            if len(stack) <= depth:
                stack[:0] = [None] * (depth + 1 - len(stack))
            stack[-1], stack[-1 - depth] = stack[-1 - depth], stack[-1]
        elif op == 0x50:  # POP
            del stack[-1:]
        elif op in (0x52, 0x53, 0x55, 0x5D):  # stores
            del stack[-2:]
        elif op in (0x37, 0x39, 0x3E, 0x5E):  # copies
            del stack[-3:]
        elif op in (0x30, 0x32, 0x33, 0x34, 0x36, 0x38, 0x3A, 0x3D, 0x58, 0x59, 0x5A):
            stack.append(None)
        elif op in (0x15, 0x19, 0x35, 0x51, 0x54, 0x5C):  # unary operations and loads
            del stack[-1:]
            stack.append(None)
        elif 0x01 <= op <= 0x0B or 0x10 <= op <= 0x1D or op == 0x20:
            operands = 3 if op in (0x08, 0x09) else 2
            del stack[-operands:]
            stack.append(None)
        else:
            # Never guess at operands across a branch or an unknown stack effect.
            stack.clear()
    if len(stack) < 3:
        return None
    length, source, _destination = stack[-3:]
    if source is None or source >= len(raw):
        return None
    if length is None:
        # Solidity often computes the length of embedded creation code through
        # a helper. Accept only the compiler's own layout: the copy starts right
        # after an INVALID byte and the child ends with its own metadata.
        end = _embedded_child_end(raw, source)
        return None if end is None else (source, end)
    if not length or source + length > len(raw):
        return None
    return source, source + length


def _embedded_child_end(raw: bytes, source: int) -> Optional[int]:
    if source < 1 or raw[source - 1] != 0xFE:
        return None
    marker = raw.find(b"\xa2\x64ipfs", source)
    if marker < 0:
        marker = raw.find(b"\xa1\x64solc", source)
    if marker < 0:
        return None
    for end in range(marker + 3, min(len(raw), marker + 256) + 1):
        if end - 2 < marker:
            continue
        length = int.from_bytes(raw[end - 2 : end], "big")
        if length == end - 2 - marker and _is_solidity_metadata(raw[marker : end - 2]):
            return end
    return None


def _has_delegatecall(code: str, *, ignore_embedded: bool = True) -> bool:
    raw = _hex_bytes(code, "contract code")
    # Solidity metadata is a known-key CBOR map followed by its two-byte length.
    if len(raw) >= 2:
        metadata_length = int.from_bytes(raw[-2:], "big")
        metadata_start = len(raw) - metadata_length - 2
        metadata = raw[metadata_start:-2]
        if (
            metadata_start >= 0
            and 0x5B not in metadata
            and _is_solidity_metadata(metadata)
            and _metadata_follows_terminal_instruction(raw, metadata_start)
        ):
            raw = raw[:metadata_start]
    recent: deque[int] = deque(maxlen=8)
    embedded = bytearray(len(raw))
    delegates = []
    offset = 0
    while offset < len(raw):
        opcode = raw[offset]
        if opcode == 0xF4:
            delegates.append(offset)
        elif opcode == 0x39 and ignore_embedded and not embedded[offset]:
            # A child's own CODECOPY uses offsets relative to the child.
            copied = _copy_range(raw, recent)
            if copied is not None:
                start, end = copied
                embedded[start:end] = b"\x01" * (end - start)
        recent.append(offset)
        if 0x60 <= opcode <= 0x7F:
            offset += 2 + (opcode - 0x60)
        else:
            offset += 1
    return any(not embedded[pc] for pc in delegates)


def _detect_proxy(
    rpc: Rpc, address: str, accept_admin_slot_only: bool = False
) -> ProxyInfo:
    proxy_code = rpc.get_code(address)
    if len(_hex_bytes(proxy_code, "contract code")) == 0:
        raise NoContractCodeError
    if _is_delegated_eoa(proxy_code):
        return ProxyInfo(
            is_proxy=False,
            kind="none",
            implementation=None,
            admin=None,
            control_start=address,
            pending=None,
            proxy_code=proxy_code,
            reported_kind="delegated",
        )
    implementation = _storage_address(rpc.get_storage(address, EIP1967_IMPLEMENTATION_SLOT))
    admin = _storage_address(rpc.get_storage(address, EIP1967_ADMIN_SLOT))
    beacon = _storage_address(rpc.get_storage(address, EIP1967_BEACON_SLOT))
    old_implementation = _storage_address(
        rpc.get_storage(address, ZEPPELINOS_IMPLEMENTATION_SLOT)
    )
    old_admin = _storage_address(rpc.get_storage(address, ZEPPELINOS_ADMIN_SLOT))

    if beacon is not None:
        beacon_implementation = _try_address(rpc, beacon, IMPLEMENTATION)
        beacon_owner = _try_address(rpc, beacon, OWNER)
        return ProxyInfo(
            is_proxy=True,
            kind="beacon",
            implementation=beacon_implementation,
            admin=admin,
            control_start=beacon_owner,
            pending=_try_address(rpc, beacon, PENDING_OWNER),
            proxy_code=proxy_code,
            secondary_control_start=admin,
            has_secondary_control=admin is not None,
            beacon=beacon,
        )

    if implementation is not None or (accept_admin_slot_only and admin is not None):
        is_uups = (
            implementation is not None
            and _try_call(rpc, implementation, PROXIABLE_UUID) is not None
        )
        owner = _try_address(rpc, address, OWNER) if is_uups else None
        pending_owner = (
            _try_address(rpc, address, PENDING_OWNER) if is_uups else None
        )
        if admin is None and is_uups:
            return ProxyInfo(
                is_proxy=True,
                kind="uups",
                implementation=implementation,
                admin=None,
                control_start=owner,
                pending=pending_owner,
                proxy_code=proxy_code,
                has_secondary_control=False,
            )
        return ProxyInfo(
            is_proxy=True,
            kind="eip1967",
            implementation=implementation,
            admin=admin,
            control_start=admin,
            pending=pending_owner,
            proxy_code=proxy_code,
            secondary_control_start=owner,
            has_secondary_control=is_uups,
        )

    if old_implementation is not None or old_admin is not None:
        return ProxyInfo(
            is_proxy=True,
            kind="zeppelinos",
            implementation=old_implementation,
            admin=old_admin,
            control_start=old_admin,
            pending=None,
            proxy_code=proxy_code,
        )

    has_delegatecall = _has_delegatecall(proxy_code, ignore_embedded=admin is None)
    compound_admin = _try_address(rpc, address, ADMIN)
    if compound_admin is not None:
        compound_implementation = _try_address(rpc, address, IMPLEMENTATION)
        if compound_implementation is not None or has_delegatecall:
            return ProxyInfo(
                is_proxy=True,
                kind="compound",
                implementation=compound_implementation,
                admin=compound_admin,
                control_start=compound_admin,
                pending=_try_address(rpc, address, PENDING_ADMIN),
                proxy_code=proxy_code,
            )

    minimal_implementation = _minimal_implementation(proxy_code)
    if minimal_implementation is not None:
        implementation_code = rpc.get_code(minimal_implementation)
        if _has_delegatecall(implementation_code):
            return ProxyInfo(
                is_proxy=True,
                kind="unrecognized",
                implementation=minimal_implementation,
                admin=None,
                control_start=None,
                pending=None,
                proxy_code=proxy_code,
            )
        return ProxyInfo(
            is_proxy=True,
            kind="minimal",
            implementation=minimal_implementation,
            admin=None,
            control_start=None,
            pending=None,
            proxy_code=proxy_code,
            no_upgrade_path=True,
        )

    if has_delegatecall:
        return ProxyInfo(
            is_proxy=True,
            kind="unrecognized",
            implementation=None,
            admin=None,
            control_start=None,
            pending=None,
            proxy_code=proxy_code,
        )

    return ProxyInfo(
        is_proxy=False,
        kind="none",
        implementation=None,
        admin=None,
        control_start=None,
        pending=None,
        proxy_code=proxy_code,
        no_upgrade_path=True,
    )


def _nested_proxy(rpc: Rpc, address: Optional[str]) -> Optional[ProxyInfo]:
    if address is None:
        return None
    try:
        candidate = _detect_proxy(rpc, address, accept_admin_slot_only=True)
    except NoContractCodeError:
        return None
    if candidate.kind in {"eip1967", "uups", "beacon", "zeppelinos", "compound"}:
        return candidate
    return None


def _follow_control(
    rpc: Rpc, start: Optional[str]
) -> Tuple[List[str], Dict[str, str], bool]:
    if start is None:
        return [], {}, False
    path: List[str] = []
    code_by_address: Dict[str, str] = {}
    current = start
    unresolved = False
    while len(path) < 6:
        path.append(current)
        code = rpc.get_code(current)
        code_by_address[current] = code
        if len(_hex_bytes(code, "contract code")) == 0 or _is_delegated_eoa(code):
            break
        owner = _try_address(rpc, current, OWNER)
        if owner is None:
            break
        if owner in path or len(path) == 6:
            unresolved = True
            break
        current = owner
    return path, code_by_address, unresolved


def _pending_addresses(
    rpc: Rpc,
    initial: Optional[str],
    addresses: List[str],
    controller: Optional[str],
) -> List[str]:
    pending: List[str] = []
    if initial is not None:
        pending.append(initial)
    for address in addresses:
        candidate = _try_address(rpc, address, PENDING_OWNER)
        if candidate is not None and candidate not in pending:
            pending.append(candidate)
    return [address for address in pending if address != controller]


def _delay_at(rpc: Rpc, address: str) -> Tuple[Optional[int], bool]:
    answers: List[int] = []
    answered = 0
    for selector in (GET_MIN_DELAY, DELAY, GET_DELAY, MINIMUM_DELAY):
        value = _try_call(rpc, address, selector)
        if value is not None:
            answered += 1
            number = _word_number(value)
            if number is None:
                return None, True
            answers.append(number)
    if answered == 4 or any(value > MAX_DELAY_SECONDS for value in answers):
        return None, True
    return (answers[0] if answers else None), False


def _is_pinned_safe(rpc: Rpc, controller: str, code: str) -> bool:
    if _sha256_hex(code, "controller code") not in SAFE_PROXY_HASHES:
        return False
    singleton = _storage_address(rpc.get_storage(controller, "0x0"))
    if singleton not in SAFE_SINGLETONS:
        return False
    return _sha256_hex(rpc.get_code(singleton), "singleton code") == SAFE_SINGLETONS[singleton]


def _classify_controller(
    rpc: Rpc, controller: Optional[str], code: Optional[str]
) -> Tuple[str, Optional[int], Optional[int], Optional[int]]:
    if controller is None:
        return "unknown", None, None, None
    if code is None:
        code = rpc.get_code(controller)
    if len(_hex_bytes(code, "contract code")) == 0:
        return "one_key", None, None, None
    if _is_delegated_eoa(code):
        return "one_key", None, None, None

    threshold_value = _try_call(rpc, controller, GET_THRESHOLD)
    owners_value = _try_call(rpc, controller, GET_OWNERS)
    if threshold_value is not None and owners_value is not None:
        if not _is_pinned_safe(rpc, controller, code):
            return "unknown", None, None, None
        threshold = _word_number(threshold_value)
        owners_total = _owners_count(owners_value)
        if (
            threshold is None
            or owners_total is None
            or threshold == 0
            or threshold > owners_total
        ):
            return "unknown", None, None, None
        modules_call = (
            GET_MODULES_PAGINATED
            + format(1, "064x")
            + format(10, "064x")
        )
        modules_value = _try_call(rpc, controller, modules_call)
        if modules_value is not None:
            modules_total = _owners_count(modules_value)
            if modules_total is None or modules_total > 0:
                return "unknown", None, None, None
        else:
            old_modules_value = _try_call(rpc, controller, GET_MODULES)
            if old_modules_value is not None:
                old_modules_total = _owners_count(old_modules_value)
                if old_modules_total is None or old_modules_total > 0:
                    return "unknown", None, None, None
        return "multisig", threshold, owners_total, None

    delay_seconds, invalid_delay = _delay_at(rpc, controller)
    if invalid_delay:
        return "unknown", None, None, None
    if delay_seconds is not None:
        return "timelock", None, None, delay_seconds
    return "unknown", None, None, None


def _duration(seconds: int) -> str:
    hours = seconds // 3600
    if not hours:
        return "less than one hour"
    if hours > 72 and hours % 24 == 0:
        days = hours // 24
        return f"{days} days"
    return "1 hour" if hours == 1 else f"{hours} hours"


def _answer(
    control_kind: str,
    signers_required: Optional[int],
    delay_seconds: Optional[int],
    proxy_kind: str,
    signers_total: Optional[int] = None,
) -> Answer:
    if control_kind == "none":
        return Answer(color="GREEN", sentence=NO_UPGRADE_SENTENCE)
    if control_kind == "unknown":
        sentence = (
            UNRECOGNIZED_SENTENCE
            if proxy_kind == "unrecognized"
            else UNKNOWN_SENTENCE
        )
        return Answer(color="RED", sentence=sentence)
    if delay_seconds and control_kind in {"one_key", "multisig"}:
        who = (
            "One wallet key controls upgrades"
            if control_kind == "one_key"
            else f"It takes {signers_required} of {signers_total} signers"
        )
        return Answer(
            color="YELLOW",
            sentence=(
                f"Partly. {who}, and the contract makes every upgrade wait "
                f"{_duration(delay_seconds)} in public first."
            ),
        )
    if control_kind == "one_key":
        return Answer(color="RED", sentence=RED_SENTENCE)
    if control_kind == "multisig":
        required = signers_required if signers_required is not None else 1
        if required == 1:
            return Answer(color="RED", sentence=ONE_OF_MANY_SENTENCE)
        sentence = (
            f"Partly. It takes {required} signers, "
            "but once they agree the change is instant."
        )
        return Answer(color="YELLOW", sentence=sentence)
    if control_kind == "timelock" and delay_seconds is not None:
        if delay_seconds == 0:
            return Answer(color="RED", sentence=ZERO_DELAY_SENTENCE)
        if delay_seconds >= 24 * 60 * 60:
            sentence = (
                f"No. Any change must wait at least {_duration(delay_seconds)} in public "
                "before it takes effect."
            )
            return Answer(color="GREEN", sentence=sentence)
        sentence = (
            f"Partly. Any change must wait {_duration(delay_seconds)} in public, "
            "which is less than one day."
        )
        return Answer(color="YELLOW", sentence=sentence)
    return Answer(color="RED", sentence=UNKNOWN_SENTENCE)


def _assess_control(
    rpc: Rpc, start: Optional[str], proxy_kind: str, upgrade_delay: Optional[int] = None
) -> ControlAssessment:
    path, code_by_address, unresolved = _follow_control(rpc, start)
    controller = path[-1] if path else None
    if unresolved:
        kind = "unknown"
        signers_required = None
        signers_total = None
        delay_seconds = None
    else:
        controller_code = code_by_address.get(controller) if controller else None
        (
            kind,
            signers_required,
            signers_total,
            delay_seconds,
        ) = _classify_controller(rpc, controller, controller_code)
    if upgrade_delay is not None:
        delay_seconds = upgrade_delay
    return ControlAssessment(
        path=path,
        controller=controller,
        kind=kind,
        signers_required=signers_required,
        signers_total=signers_total,
        delay_seconds=delay_seconds,
        answer=_answer(kind, signers_required, delay_seconds, proxy_kind, signers_total),
    )


def _worse_answer(current: Answer, candidate: Answer) -> Answer:
    risk = {"GREEN": 0, "YELLOW": 1, "RED": 2}
    return candidate if risk[candidate.color] > risk[current.color] else current


def _merge_decision(
    current: Answer,
    decided_by: Optional[str],
    candidate: Answer,
    candidate_decider: Optional[str],
) -> Tuple[Answer, Optional[str]]:
    worse = _worse_answer(current, candidate)
    if worse is candidate:
        return candidate, candidate_decider
    return current, decided_by


def _pending_answer(
    rpc: Rpc, address: str, proxy_kind: str
) -> Tuple[Answer, str]:
    code = rpc.get_code(address)
    kind, required, _, delay_seconds = _classify_controller(rpc, address, code)
    if kind == "timelock" and delay_seconds == 0:
        owner = _try_address(rpc, address, OWNER)
        if owner is not None:
            owner_code = rpc.get_code(owner)
            kind, required, _, _ = _classify_controller(rpc, owner, owner_code)
    answer = _answer(kind, required, delay_seconds, proxy_kind)
    if kind == "one_key":
        answer = Answer(color="RED", sentence=PENDING_ADMIN_SENTENCE)
    return answer, kind


def _default_explorer_transport(url: str) -> Dict[str, Any]:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": f"openwatch/{__version__}",
        },
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))


def _verified_source(
    explorer_api: Optional[str],
    address: str,
    transport: Optional[ExplorerTransport] = None,
) -> str:
    if explorer_api is None:
        return "unknown"
    query = urllib.parse.urlencode(
        {"module": "contract", "action": "getsourcecode", "address": address}
    )
    url = explorer_api + ("&" if "?" in explorer_api else "?") + query
    try:
        payload = (transport or _default_explorer_transport)(url)
        if isinstance(payload, dict) and payload.get("status") not in (None, "1", 1):
            return "unknown"
        result = payload.get("result") if isinstance(payload, dict) else None
        if not isinstance(result, list) or not result or not isinstance(result[0], dict):
            return "unknown"
        source = result[0].get("SourceCode")
        if not isinstance(source, str):
            return "unknown"
        return "yes" if source.strip() else "no"
    except Exception:
        return "unknown"


def _role_member_count(rpc: Rpc, controller: Optional[str]) -> Optional[int]:
    if controller is None:
        return None
    value = _try_call(rpc, controller, ROLE_MEMBER_COUNT + ("0" * 64))
    if value is None:
        return None
    try:
        return _word_number(value)
    except RpcError:
        return None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _rpc_host(url: str) -> str:
    return urllib.parse.urlsplit(url).hostname or "unknown"


def _gray_receipt(
    address: str,
    chain_name: str,
    chain_id: int,
    rpc_url: str,
    receipt_kind: str,
) -> Receipt:
    return Receipt(
        receipt_version=1,
        kind=receipt_kind,
        tool=Tool(name="openwatch", version=__version__, check="check-1"),
        subject=Subject(chain=chain_name, chain_id=chain_id, address=address),
        read_at=ReadAt(utc=_utc_now(), block=0, rpc_host=_rpc_host(rpc_url)),
        code=Code(
            is_proxy=False,
            proxy_kind="none",
            implementation=None,
            implementation_code_sha256=None,
            proxy_code_sha256=None,
            verified="unknown",
        ),
        control=Control(
            admin=None,
            path=[],
            controller=None,
            pending=None,
            decided_by=None,
            kind="unknown",
            signers_required=None,
            signers_total=None,
            delay_seconds=None,
        ),
        answer=Answer(color="GRAY", sentence=GRAY_SENTENCE),
        signature=None,
    )


def run_check(
    address: str,
    rpc: Rpc,
    chain_name: str,
    chain_config: Optional[Dict[str, Any]] = None,
    receipt_kind: str = "check",
    explorer_transport: Optional[ExplorerTransport] = None,
    block_number: Optional[int] = None,
    chain_id: Optional[int] = None,
    check_explorer: bool = True,
) -> CheckResult:
    """Read the chain and return a receipt without signing or sending anything."""
    address = address.lower()
    if ADDRESS_RE.fullmatch(address) is None:
        raise ValueError("The contract address must be 0x followed by 40 hexadecimal characters.")
    rpc_url = rpc.url
    configured_chain_id = CHAINS.get(chain_name, {}).get("chain_id")
    try:
        if block_number is None:
            block_number = rpc.block_number()
        rpc.pin_block(block_number)
        if chain_id is None:
            chain_id = rpc.chain_id()
        proxy = _detect_proxy(rpc, address)
        proxy_kind = proxy.reported_kind or proxy.kind
        implementation_hash = None
        implementation = proxy.implementation
        if proxy.no_upgrade_path and not proxy.is_proxy:
            implementation = _try_address(rpc, address, IMPLEMENTATION)
        is_beacon = False
        if implementation is not None:
            implementation_code = rpc.get_code(implementation)
            if not proxy.is_proxy and _hex_bytes(implementation_code, "implementation code"):
                is_beacon = True
                proxy = replace(
                    proxy,
                    implementation=implementation,
                    control_start=_try_address(rpc, address, OWNER),
                    pending=_try_address(rpc, address, PENDING_OWNER),
                    no_upgrade_path=False,
                )
            if proxy.implementation is not None:
                implementation_hash = _sha256_hex(implementation_code, "implementation code")

        if proxy.no_upgrade_path:
            path: List[str] = []
            controller = None
            control_kind = "none"
            signers_required = None
            signers_total = None
            delay_seconds = None
            pending = None
            decided_by = None
            answer = _answer(
                control_kind, signers_required, delay_seconds, proxy_kind
            )
        else:
            upgrade_delay = (
                _upgrade_delay(rpc, address) if proxy_kind == "uups" or is_beacon else None
            )
            primary = _assess_control(rpc, proxy.control_start, proxy_kind, upgrade_delay)
            path = primary.path
            controller = primary.controller
            control_kind = primary.kind
            signers_required = primary.signers_required
            signers_total = primary.signers_total
            delay_seconds = primary.delay_seconds
            answer = primary.answer
            decided_by = None

            secondary = None
            if proxy.has_secondary_control:
                secondary = _assess_control(
                    rpc, proxy.secondary_control_start, proxy_kind
                )
                answer, decided_by = _merge_decision(
                    answer,
                    decided_by,
                    secondary.answer,
                    secondary.controller or address,
                )

            pending_targets = list(path)
            if secondary is not None:
                for followed in secondary.path:
                    if followed not in pending_targets:
                        pending_targets.append(followed)
            if proxy.admin is not None and proxy.admin not in pending_targets:
                pending_targets.insert(0, proxy.admin)
            candidates = _pending_addresses(
                rpc, proxy.pending, pending_targets, controller
            )

            pending = None
            pending_risk = -1
            color_risk = {"GREEN": 0, "YELLOW": 1, "RED": 2}
            for candidate in candidates:
                candidate_answer, _ = _pending_answer(rpc, candidate, proxy_kind)
                candidate_risk = color_risk[candidate_answer.color]
                if candidate_risk > pending_risk:
                    pending = candidate
                    pending_risk = candidate_risk
                answer, decided_by = _merge_decision(
                    answer,
                    decided_by,
                    candidate_answer,
                    candidate,
                )

            if (
                pending is None
                and secondary is not None
                and secondary.controller is not None
                and secondary.controller != controller
            ):
                pending = secondary.controller

            nested_targets: List[str] = []

            def add_nested_target(candidate: Optional[str]) -> None:
                if candidate is not None and candidate not in nested_targets:
                    nested_targets.append(candidate)

            add_nested_target(proxy.implementation)
            add_nested_target(proxy.beacon)
            for followed in primary.path:
                add_nested_target(followed)
            if secondary is not None:
                for followed in secondary.path:
                    add_nested_target(followed)

            inspected = {address}
            while nested_targets:
                nested_address = nested_targets.pop(0)
                if nested_address in inspected:
                    continue
                inspected.add(nested_address)
                nested = _nested_proxy(rpc, nested_address)
                if nested is None:
                    continue
                nested_primary = _assess_control(
                    rpc, nested.control_start, nested.kind
                )
                answer, decided_by = _merge_decision(
                    answer,
                    decided_by,
                    nested_primary.answer,
                    nested_address,
                )
                nested_paths = list(nested_primary.path)
                nested_secondary = None
                if nested.has_secondary_control:
                    nested_secondary = _assess_control(
                        rpc, nested.secondary_control_start, nested.kind
                    )
                    answer, decided_by = _merge_decision(
                        answer,
                        decided_by,
                        nested_secondary.answer,
                        nested_address,
                    )
                    nested_paths.extend(
                        followed
                        for followed in nested_secondary.path
                        if followed not in nested_paths
                    )
                if nested.admin is not None and nested.admin not in nested_paths:
                    nested_paths.insert(0, nested.admin)
                nested_candidates = _pending_addresses(
                    rpc,
                    nested.pending,
                    nested_paths,
                    nested_primary.controller,
                )
                for candidate in nested_candidates:
                    candidate_answer, _ = _pending_answer(
                        rpc, candidate, nested.kind
                    )
                    answer, decided_by = _merge_decision(
                        answer,
                        decided_by,
                        candidate_answer,
                        candidate,
                    )
                add_nested_target(nested.implementation)
                add_nested_target(nested.beacon)
                for followed in nested_paths:
                    add_nested_target(followed)

        if is_beacon:
            answer = Answer(answer.color, f"{BEACON_SENTENCE} {answer.sentence}")
        target = proxy.implementation or address
        explorer_api = chain_config.get("explorer_api") if chain_config else None
        verified = (
            _verified_source(explorer_api, target, explorer_transport)
            if check_explorer
            else "unknown"
        )
        role_count = _role_member_count(rpc, controller)
        receipt = Receipt(
            receipt_version=1,
            kind=receipt_kind,
            tool=Tool(name="openwatch", version=__version__, check="check-1"),
            subject=Subject(chain=chain_name, chain_id=chain_id, address=address),
            read_at=ReadAt(
                utc=_utc_now(), block=block_number, rpc_host=_rpc_host(rpc_url)
            ),
            code=Code(
                is_proxy=proxy.is_proxy,
                proxy_kind=proxy_kind,
                implementation=proxy.implementation,
                implementation_code_sha256=implementation_hash,
                proxy_code_sha256=_sha256_hex(proxy.proxy_code, "proxy code"),
                verified=verified,
            ),
            control=Control(
                admin=proxy.admin,
                path=path,
                controller=controller,
                pending=pending,
                decided_by=decided_by,
                kind=control_kind,
                signers_required=signers_required,
                signers_total=signers_total,
                delay_seconds=delay_seconds,
            ),
            answer=answer,
            signature=None,
        )
        try:
            receipt.validate()
        except ValueError:
            gray = _gray_receipt(
                address, chain_name, configured_chain_id or chain_id, rpc_url, receipt_kind
            )
            gray.validate()
            return CheckResult(receipt=gray)
        return CheckResult(receipt=receipt, role_member_count=role_count)
    except RpcError:
        if not configured_chain_id and not chain_id:
            raise  # No network number for a custom receipt.
        gray = _gray_receipt(
            address, chain_name, configured_chain_id or chain_id, rpc_url, receipt_kind
        )
        gray.validate()
        return CheckResult(receipt=gray)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Answer: Can one person change this contract tonight?"
    )
    parser.add_argument("address", help="the contract address to read")
    parser.add_argument("--chain", choices=sorted(CHAINS), help="the public network name")
    parser.add_argument("--rpc", help="a JSON-RPC URL that overrides the network RPC")
    parser.add_argument("--json", action="store_true", help="print the full receipt as JSON")
    parser.add_argument("--receipt", help="write the receipt JSON to this file")
    parser.add_argument(
        "--no-explorer",
        action="store_true",
        help="skip verified-source lookup and report it as unknown",
    )
    parser.add_argument(
        "--kind",
        choices=("check", "pre-change", "after-the-fact"),
        default="check",
        help="the receipt kind",
    )
    return parser


def _write_receipt(path: str, receipt: Receipt) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(receipt.to_json() + "\n")


def _fix_line(receipt: Receipt) -> str:
    sentence = receipt.answer.sentence.removeprefix(BEACON_SENTENCE + " ")
    if sentence in (UNKNOWN_SENTENCE, UNRECOGNIZED_SENTENCE):
        return UNKNOWN_FIX
    if sentence == ZERO_DELAY_SENTENCE:
        return ZERO_DELAY_FIX
    return RED_FIX


def _emit_result(args: argparse.Namespace, result: CheckResult) -> int:
    if args.receipt:
        try:
            _write_receipt(args.receipt, result.receipt)
        except OSError:
            print("Could not write the receipt file.", file=sys.stderr)
            return 2

    if args.json:
        output = result.receipt.to_dict()
        print(json.dumps(output, separators=(",", ":")))
        if result.receipt.answer.color == "RED":
            print(_fix_line(result.receipt), file=sys.stderr)
    else:
        print(result.receipt.answer.sentence)
        print(f"Block: {result.receipt.read_at.block}")
        for followed in result.receipt.control.path:
            print(f"Followed: {followed}")
        print(f"Verified source: {result.receipt.code.verified}")
        if result.receipt.answer.color == "RED":
            print(_fix_line(result.receipt))

    return 2 if result.receipt.answer.color == "GRAY" else 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.chain is None and args.rpc is None:
        parser.error("choose --chain or provide --rpc")

    address = args.address.lower()
    if ADDRESS_RE.fullmatch(address) is None:
        parser.error("the address must be 0x followed by 40 hexadecimal characters")

    config = CHAINS.get(args.chain) if args.chain else None
    rpc_url = args.rpc or config["rpc"]
    try:
        if any(character.isspace() for character in rpc_url):
            raise ValueError
        parsed_rpc = urllib.parse.urlsplit(rpc_url)
        parsed_rpc.port
    except ValueError:
        parser.error("the RPC URL could not be parsed")
    if parsed_rpc.scheme not in ("http", "https") or parsed_rpc.hostname is None:
        parser.error("the RPC URL must use http or https and include a host")

    chain_name = args.chain or "custom"
    rpc = Rpc(rpc_url)
    try:
        block_number = rpc.block_number()
        rpc.pin_block(block_number)
        answered_chain_id = rpc.chain_id()
    except RpcError:
        if config is None:
            print(GRAY_SENTENCE, file=sys.stderr if args.json else sys.stdout)
            return 2  # Cannot write a custom receipt without a chain ID.
        gray = _gray_receipt(
            address,
            chain_name,
            int(config["chain_id"]),
            rpc_url,
            args.kind,
        )
        gray.validate()
        if not args.json and not args.receipt:
            print(GRAY_SENTENCE)
            return 2
        return _emit_result(args, CheckResult(receipt=gray))
    if config is None and answered_chain_id <= 0:
        print("The RPC must return a positive chain ID.", file=sys.stderr)
        return 2
    if config is not None:
        expected_chain_id = int(config["chain_id"])
        if answered_chain_id != expected_chain_id:
            print(
                f"The RPC answered for network {answered_chain_id}, but --chain "
                f"{args.chain} is network {expected_chain_id}. Check the --rpc URL.",
                file=sys.stderr,
            )
            return 2
    try:
        result = run_check(
            address=address,
            rpc=rpc,
            chain_name=chain_name,
            chain_config=config,
            receipt_kind=args.kind,
            block_number=block_number,
            chain_id=answered_chain_id,
            check_explorer=not args.no_explorer,
        )
    except NoContractCodeError:
        print(
            f"There is no contract code at this address on {chain_name}. "
            "Check the address and the network.",
            file=sys.stderr,
        )
        return 2

    return _emit_result(args, result)


if __name__ == "__main__":
    sys.exit(main())
