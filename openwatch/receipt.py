"""The versioned receipt shared by Open Watch and receipt readers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import re
from typing import Any, Dict, List, Optional


ADDRESS_RE = re.compile(r"^0x[0-9a-f]{40}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
SIGNATURE_RE = re.compile(r"^0x[0-9a-fA-F]{130}$")
# Keep the shared reader standalone. A test checks this against chains.py.
CHAIN_IDS = {"ethereum": 1, "flare": 14, "songbird": 19, "coston": 16, "coston2": 114,
             "base": 8453, "arbitrum": 42161}
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
UTC_RE = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$"
)
KINDS = {"check", "pre-change", "after-the-fact"}
BEACON_PREFIX = (
    "This is a beacon: whoever controls it can change the code of every contract "
    "that points at it. "
)
PROXY_KINDS = {
    "eip1967",
    "uups",
    "beacon",
    "compound",
    "minimal",
    "zeppelinos",
    "unrecognized",
    "delegated",
    "none",
}
CONTROL_KINDS = {"one_key", "multisig", "timelock", "none", "unknown"}
COLORS = {"RED", "YELLOW", "GREEN", "GRAY"}
VERIFIED_VALUES = {"yes", "no", "unknown"}


def _is_int(value: Any) -> bool:
    return type(value) is int


def validate_chain(chain: str, chain_id: int) -> None:
    if not _is_int(chain_id) or chain_id <= 0:
        raise ValueError("The chain_id must be a positive integer.")
    if not isinstance(chain, str) or (chain != "custom" and CHAIN_IDS.get(chain) != chain_id):
        raise ValueError("Use a supported lowercase name and its matching chain_id, or custom.")


def validate_utc(value: Any, message: str) -> None:
    match = UTC_RE.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ValueError(message)
    try:
        datetime(*map(int, match.groups()))
    except ValueError:
        raise ValueError(message) from None


def _require_dict(value: Any, field: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"Receipt field {field} must be an object.")
    return value


def _require_fields(value: Dict[str, Any], field: str, names: List[str]) -> None:
    for name in names:
        if name not in value:
            raise ValueError(f"Receipt field {field}.{name} is missing.")
    extras = sorted(set(value) - set(names))
    if extras:
        raise ValueError(f"Receipt field {field} has an unknown field named {extras[0]}.")


def _require_address(value: Any, field: str, optional: bool = False) -> None:
    if optional and value is None:
        return
    if not isinstance(value, str) or ADDRESS_RE.fullmatch(value) is None:
        raise ValueError(f"Receipt field {field} must be a lowercase address.")


def _require_hash(value: Any, field: str, optional: bool = False) -> None:
    if optional and value is None:
        return
    if not isinstance(value, str) or HASH_RE.fullmatch(value) is None:
        raise ValueError(f"Receipt field {field} must be a lowercase sha256 hash.")


@dataclass(frozen=True)
class Tool:
    name: str
    version: str
    check: str


@dataclass(frozen=True)
class Subject:
    chain: str
    chain_id: int
    address: str


@dataclass(frozen=True)
class ReadAt:
    utc: str
    block: int
    rpc_host: str


@dataclass(frozen=True)
class Code:
    is_proxy: bool
    proxy_kind: str
    implementation: Optional[str]
    implementation_code_sha256: Optional[str]
    proxy_code_sha256: Optional[str]
    verified: str


@dataclass(frozen=True)
class Control:
    admin: Optional[str]
    path: List[str]
    controller: Optional[str]
    pending: Optional[str]
    decided_by: Optional[str]
    kind: str
    signers_required: Optional[int]
    signers_total: Optional[int]
    delay_seconds: Optional[int]


@dataclass(frozen=True)
class Answer:
    color: str
    sentence: str


@dataclass(frozen=True)
class Signature:
    scheme: str
    signer: str
    value: str


def validate_signature(signature: Optional[Signature]) -> None:
    """Check the format of a wallet signature without verifying it."""
    if signature is None:
        return
    if not isinstance(signature, Signature):
        raise ValueError("The signature must be an object or null.")
    if signature.scheme not in ("eip191", "eip1271"):
        raise ValueError("The signature scheme must be eip191 or eip1271.")
    if not isinstance(signature.signer, str) or not ADDRESS_RE.fullmatch(signature.signer):
        raise ValueError("The signer must be a lowercase address.")
    value = signature.value
    if signature.scheme == "eip191":
        if not isinstance(value, str) or not SIGNATURE_RE.fullmatch(value):
            raise ValueError(
                "The signature must be 0x followed by exactly 130 hexadecimal characters."
            )
    elif value == "0x":
        return  # The record checks on-chain approval.
    elif not isinstance(value, str) or not re.fullmatch(r"0x(?:[0-9a-fA-F]{2}){65,}", value):
        raise ValueError(
            "The multisig signature needs 0x alone or 0x and an even number of hexadecimal "
            "characters, at least 130."
        )


@dataclass(frozen=True)
class Receipt:
    receipt_version: int
    kind: str
    tool: Tool
    subject: Subject
    read_at: ReadAt
    code: Code
    control: Control
    answer: Answer
    signature: Optional[Signature]

    def to_dict(self) -> Dict[str, Any]:
        """Return the exact public receipt shape in its documented order."""
        return {
            "receipt_version": self.receipt_version,
            "kind": self.kind,
            "tool": {
                "name": self.tool.name,
                "version": self.tool.version,
                "check": self.tool.check,
            },
            "subject": {
                "chain": self.subject.chain,
                "chain_id": self.subject.chain_id,
                "address": self.subject.address,
            },
            "read_at": {
                "utc": self.read_at.utc,
                "block": self.read_at.block,
                "rpc_host": self.read_at.rpc_host,
            },
            "code": {
                "is_proxy": self.code.is_proxy,
                "proxy_kind": self.code.proxy_kind,
                "implementation": self.code.implementation,
                "implementation_code_sha256": self.code.implementation_code_sha256,
                "proxy_code_sha256": self.code.proxy_code_sha256,
                "verified": self.code.verified,
            },
            "control": {
                "admin": self.control.admin,
                "path": list(self.control.path),
                "controller": self.control.controller,
                "pending": self.control.pending,
                "decided_by": self.control.decided_by,
                "kind": self.control.kind,
                "signers_required": self.control.signers_required,
                "signers_total": self.control.signers_total,
                "delay_seconds": self.control.delay_seconds,
            },
            "answer": {
                "color": self.answer.color,
                "sentence": self.answer.sentence,
            },
            "signature": None
            if self.signature is None
            else {
                "scheme": self.signature.scheme,
                "signer": self.signature.signer,
                "value": self.signature.value,
            },
        }

    def to_json(self) -> str:
        """Return compact JSON in the documented field order."""
        self.validate()
        return json.dumps(self.to_dict(), separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Receipt":
        """Build and validate a receipt from plain Python values."""
        root = _require_dict(data, "receipt")
        root_names = [
            "receipt_version",
            "kind",
            "tool",
            "subject",
            "read_at",
            "code",
            "control",
            "answer",
            "signature",
        ]
        _require_fields(root, "receipt", root_names)

        tool = _require_dict(root["tool"], "tool")
        subject = _require_dict(root["subject"], "subject")
        read_at = _require_dict(root["read_at"], "read_at")
        code = _require_dict(root["code"], "code")
        control = _require_dict(root["control"], "control")
        answer = _require_dict(root["answer"], "answer")
        _require_fields(tool, "tool", ["name", "version", "check"])
        _require_fields(subject, "subject", ["chain", "chain_id", "address"])
        _require_fields(read_at, "read_at", ["utc", "block", "rpc_host"])
        _require_fields(
            code,
            "code",
            [
                "is_proxy",
                "proxy_kind",
                "implementation",
                "implementation_code_sha256",
                "proxy_code_sha256",
                "verified",
            ],
        )
        _require_fields(
            control,
            "control",
            [
                "admin",
                "path",
                "controller",
                "pending",
                "decided_by",
                "kind",
                "signers_required",
                "signers_total",
                "delay_seconds",
            ],
        )
        _require_fields(answer, "answer", ["color", "sentence"])

        signature_data = root["signature"]
        signature = None
        if signature_data is not None:
            signature_data = _require_dict(signature_data, "signature")
            _require_fields(signature_data, "signature", ["scheme", "signer", "value"])
            signature = Signature(**signature_data)

        receipt = cls(
            receipt_version=root["receipt_version"],
            kind=root["kind"],
            tool=Tool(**tool),
            subject=Subject(**subject),
            read_at=ReadAt(**read_at),
            code=Code(**code),
            control=Control(**control),
            answer=Answer(**answer),
            signature=signature,
        )
        receipt.validate()
        return receipt

    def validate(self) -> None:
        """Raise ValueError when any receipt field is missing or has the wrong type."""
        if not _is_int(self.receipt_version) or self.receipt_version != 1:
            raise ValueError("Receipt version must be 1.")
        if not isinstance(self.kind, str) or self.kind not in KINDS:
            raise ValueError("Receipt kind is not supported.")

        if not isinstance(self.tool, Tool):
            raise ValueError("Receipt field tool must be an object.")
        if self.tool.name != "openwatch":
            raise ValueError("Receipt tool name must be openwatch.")
        if (
            not isinstance(self.tool.version, str)
            or VERSION_RE.fullmatch(self.tool.version) is None
        ):
            raise ValueError("Receipt tool version must use three numeric parts.")
        if not isinstance(self.tool.check, str) or not self.tool.check:
            raise ValueError("Receipt tool check must be text.")

        if not isinstance(self.subject, Subject):
            raise ValueError("Receipt field subject must be an object.")
        validate_chain(self.subject.chain, self.subject.chain_id)
        _require_address(self.subject.address, "subject.address")

        if not isinstance(self.read_at, ReadAt):
            raise ValueError("Receipt field read_at must be an object.")
        validate_utc(
            self.read_at.utc, "Receipt read_at utc must be an ISO 8601 time in whole seconds ending in Z."
        )
        if not _is_int(self.read_at.block) or self.read_at.block < 0:
            raise ValueError("Receipt read_at block must be a nonnegative integer.")
        if (
            not isinstance(self.read_at.rpc_host, str)
            or not self.read_at.rpc_host
            or any(mark in self.read_at.rpc_host for mark in ("/", "?", "#", "@", " "))
        ):
            raise ValueError("Receipt read_at rpc_host must contain only the host.")

        if not isinstance(self.code, Code):
            raise ValueError("Receipt field code must be an object.")
        if type(self.code.is_proxy) is not bool:
            raise ValueError("Receipt code is_proxy must be true or false.")
        if not isinstance(self.code.proxy_kind, str) or self.code.proxy_kind not in PROXY_KINDS:
            raise ValueError("Receipt code proxy_kind is not supported.")
        if not self.code.is_proxy and self.code.proxy_kind not in {"none", "delegated"}:
            raise ValueError(
                "Receipt code proxy_kind must be none or delegated when is_proxy is false."
            )
        if self.code.is_proxy and self.code.proxy_kind == "none":
            raise ValueError("Receipt code proxy_kind cannot be none when is_proxy is true.")
        if self.code.is_proxy and self.code.proxy_kind == "delegated":
            raise ValueError("Receipt delegated code cannot be marked as a proxy.")
        _require_address(self.code.implementation, "code.implementation", optional=True)
        _require_hash(
            self.code.implementation_code_sha256,
            "code.implementation_code_sha256",
            optional=True,
        )
        _require_hash(
            self.code.proxy_code_sha256, "code.proxy_code_sha256", optional=True
        )
        if (
            self.code.implementation is not None
            and self.code.implementation_code_sha256 is None
        ):
            raise ValueError(
                "Receipt code implementation requires implementation_code_sha256."
            )
        if (
            self.code.implementation is None
            and self.code.implementation_code_sha256 is not None
        ):
            raise ValueError(
                "Receipt code implementation_code_sha256 requires an implementation."
            )
        if not isinstance(self.code.verified, str) or self.code.verified not in VERIFIED_VALUES:
            raise ValueError("Receipt code verified must be yes, no or unknown.")

        if not isinstance(self.control, Control):
            raise ValueError("Receipt field control must be an object.")
        _require_address(self.control.admin, "control.admin", optional=True)
        if not isinstance(self.control.path, list):
            raise ValueError("Receipt control path must be a list.")
        for address in self.control.path:
            _require_address(address, "control.path")
        _require_address(self.control.controller, "control.controller", optional=True)
        _require_address(self.control.pending, "control.pending", optional=True)
        _require_address(
            self.control.decided_by, "control.decided_by", optional=True
        )
        if len(self.control.path) != len(set(self.control.path)):
            raise ValueError("Receipt control path must not contain duplicate addresses.")
        if self.control.path and self.control.controller != self.control.path[-1]:
            raise ValueError("Receipt control path must end at the controller.")
        if not self.control.path and self.control.controller is not None:
            raise ValueError("Receipt control controller must be null when the path is empty.")
        if (
            self.control.pending is not None
            and self.control.pending == self.control.controller
        ):
            raise ValueError(
                "Receipt control pending must not equal the current controller."
            )
        if not isinstance(self.control.kind, str) or self.control.kind not in CONTROL_KINDS:
            raise ValueError("Receipt control kind is not supported.")
        if self.control.kind == "none" and self.code.proxy_kind not in {"none", "minimal"}:
            raise ValueError(
                "A proxy with an upgrade slot cannot be recorded as having no upgrade path."
            )
        if self.code.proxy_kind == "delegated" and self.control.kind != "one_key":
            raise ValueError("Receipt delegated code must have one_key control.")
        for field, value in (
            ("signers_required", self.control.signers_required),
            ("signers_total", self.control.signers_total),
            ("delay_seconds", self.control.delay_seconds),
        ):
            if value is not None and (not _is_int(value) or value < 0):
                raise ValueError(f"Receipt control {field} must be a nonnegative integer or null.")
        if self.control.kind == "multisig":
            if (
                self.control.signers_required is None
                or self.control.signers_total is None
                or self.control.signers_required <= 0
                or self.control.signers_total <= 0
                or self.control.signers_required > self.control.signers_total
            ):
                raise ValueError(
                    "Receipt multisig control requires valid signer counts."
                )
        elif (
            self.control.signers_required is not None
            or self.control.signers_total is not None
        ):
            raise ValueError(
                "Receipt signer counts are only allowed for multisig control."
            )
        if self.control.kind == "none" and (
            self.control.path
            or self.control.controller is not None
            or self.control.pending is not None
            or self.control.decided_by is not None
            or self.control.delay_seconds is not None
        ):
            raise ValueError(
                "Receipt control kind none requires an empty path and no controller, "
                "pending address, deciding address or delay."
            )
        if self.control.kind == "one_key" and (
            not self.control.path or self.control.controller is None
        ):
            raise ValueError(
                "Receipt one_key control requires a path and a controller."
            )
        if self.control.kind == "timelock" and self.control.delay_seconds is None:
            raise ValueError("Receipt timelock control requires delay_seconds.")
        # Besides a timelock's own delay, delay_seconds may record the wait the
        # contract itself enforces on every upgrade (for example upgradeDelay()).
        # A wait never clears unknown control: that stays RED or GRAY below.
        if self.control.kind == "none" and self.control.delay_seconds is not None:
            raise ValueError("Receipt delay_seconds is not allowed for none control.")
        if self.control.delay_seconds is not None and (
            type(self.control.delay_seconds) is not int or self.control.delay_seconds < 0
        ):
            raise ValueError("Receipt delay_seconds must be a whole number of seconds.")
        # A beacon is not a proxy itself, but whoever controls it changes the
        # code of every proxy that points at it.
        is_beacon = (
            not self.code.is_proxy
            and self.code.proxy_kind == "none"
            and self.code.implementation is not None
            and isinstance(self.answer, Answer)
            and isinstance(self.answer.sentence, str)
            and self.answer.sentence.startswith(BEACON_PREFIX)
        )
        if not self.code.is_proxy and self.control.admin is not None:
            raise ValueError("Receipt control admin must be null when is_proxy is false.")
        if not is_beacon and not self.code.is_proxy and self.code.implementation is not None:
            raise ValueError(
                "Receipt code implementation must be null when is_proxy is false."
            )

        if not isinstance(self.answer, Answer):
            raise ValueError("Receipt field answer must be an object.")
        if not isinstance(self.answer.color, str) or self.answer.color not in COLORS:
            raise ValueError("Receipt answer color is not supported.")
        if not isinstance(self.answer.sentence, str) or not self.answer.sentence:
            raise ValueError("Receipt answer sentence must be text.")
        stripped_sentence = self.answer.sentence.strip()
        if self.answer.sentence != stripped_sentence:
            raise ValueError(
                "Receipt answer sentence must not have leading or trailing whitespace."
            )
        if stripped_sentence.startswith(BEACON_PREFIX):
            stripped_sentence = stripped_sentence[len(BEACON_PREFIX):]
        if self.answer.color == "GRAY":
            if (
                self.read_at.block != 0
                or self.code.proxy_code_sha256 is not None
                or self.control.kind != "unknown"
                or self.control.path
            ):
                raise ValueError(
                    "A GRAY receipt requires block 0, no proxy hash, unknown control "
                    "and an empty path."
                )
        if self.code.proxy_code_sha256 is None and self.answer.color != "GRAY":
            raise ValueError("Receipt code proxy_code_sha256 may be null only for GRAY.")
        if self.read_at.block == 0 and self.answer.color != "GRAY":
            raise ValueError("Receipt read_at block must be greater than zero unless GRAY.")
        if self.control.kind == "unknown" and self.answer.color in {"GREEN", "YELLOW"}:
            raise ValueError("Receipt unknown control must have a RED or GRAY answer.")
        if self.control.kind == "one_key" and self.answer.color not in (
            {"RED", "YELLOW"} if self.control.delay_seconds else {"RED"}
        ):
            raise ValueError(
                "Receipt one_key control must have a RED answer, or YELLOW with a wait."
            )
        if (
            self.control.kind == "multisig"
            and self.control.signers_required == 1
            and self.answer.color != "RED"
        ):
            raise ValueError(
                "Receipt one-signer multisig control must have a RED answer."
            )
        if self.control.kind == "multisig" and self.answer.color == "GREEN":
            raise ValueError("Receipt multisig control cannot have a GREEN answer.")
        if (
            self.control.kind == "timelock"
            and self.control.delay_seconds == 0
            and self.answer.color != "RED"
        ):
            raise ValueError("Receipt zero-delay timelock control must have a RED answer.")
        if (
            self.control.kind == "timelock"
            and self.control.delay_seconds is not None
            and 0 < self.control.delay_seconds < 24 * 60 * 60
            and self.answer.color == "GREEN"
        ):
            raise ValueError(
                "Receipt short-delay timelock control cannot have a GREEN answer."
            )
        if self.code.proxy_kind == "minimal" and self.control.kind != "none":
            raise ValueError("Receipt minimal proxy control must have kind none.")
        if (
            self.code.proxy_kind == "none"
            and not is_beacon
            and self.answer.color != "GRAY"
            and self.control.kind != "none"
        ):
            raise ValueError("Receipt non-proxy control must have kind none.")
        sentence_colors = {
            "Yes.": "RED",
            "Maybe.": "RED",
            "No.": "GREEN",
            "Partly.": "YELLOW",
        }
        for prefix, color in sentence_colors.items():
            if stripped_sentence.startswith(prefix) and self.answer.color != color:
                raise ValueError(
                    f"Receipt answer sentence starting with {prefix} must be {color}."
                )

        validate_signature(self.signature)

    def signing_digest(self) -> str:
        """Cover every receipt field except the signature itself."""
        self.validate()
        data = self.to_dict()
        data["signature"] = None
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def signing_message(self) -> str:
        return "Open Watch receipt v1 " + self.signing_digest()

    def receipt_id(self) -> str:
        """Return the chain-state identifier without labels or explorer data."""
        self.validate()
        data = self.to_dict()
        subject = dict(data["subject"])
        subject.pop("chain")
        code = dict(data["code"])
        code.pop("verified")
        state = {"subject": subject, "code": code, "control": data["control"]}
        canonical = json.dumps(state, sort_keys=True, separators=(",", ":"))
        # sha256 is used because Python's standard library does not provide keccak.
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
