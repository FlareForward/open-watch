"""Prepare Safe messages and check owner signatures without signing anything."""

import re

from .contract_list import ADDRESS_INPUT
from .keccak import keccak256
from .rpc import Rpc, RpcError


_MAGIC = "0x1626ba7e"
_DOMAIN_TYPEHASH = keccak256(b"EIP712Domain(uint256 chainId,address verifyingContract)")
_MESSAGE_TYPEHASH = keccak256(b"SafeMessage(bytes message)")


def message_hash(text: str) -> bytes:
    """The EIP-191 hash passed to isValidSignature(bytes32,bytes)."""
    body = text.encode("utf-8")
    return keccak256(b"\x19Ethereum Signed Message:\n" + str(len(body)).encode("ascii") + body)


def _word(number: int) -> bytes:
    return number.to_bytes(32, "big")


def typed_data(safe: str, chain_id: int, digest: bytes) -> tuple[dict, str]:
    """The Safe handler wraps abi.encode(bytes32), exactly the 32 digest bytes."""
    if chain_id >= 1 << 256:
        raise ValueError("The chain ID is too large for a Safe message.")
    data = {
        "types": {
            "EIP712Domain": [
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "SafeMessage": [{"name": "message", "type": "bytes"}],
        },
        "domain": {"chainId": chain_id, "verifyingContract": safe},
        "primaryType": "SafeMessage",
        "message": {"message": "0x" + digest.hex()},
    }
    domain = keccak256(_DOMAIN_TYPEHASH + _word(chain_id) + _word(int(safe, 16)))
    struct = keccak256(_MESSAGE_TYPEHASH + keccak256(digest))
    return data, "0x" + keccak256(b"\x19\x01" + domain + struct).hex()


def combine(pairs: list[str]) -> bytes:
    signatures = {}
    seen = set()
    for pair in pairs:
        address, _, value = pair.partition(":")
        if not ADDRESS_INPUT.fullmatch(address):
            raise ValueError("Use OWNER:SIG with a 0x address for each owner.")
        owner = int(address, 16)
        value = value.removeprefix("0x")
        if not re.fullmatch(r"[0-9a-fA-F]{130}", value):
            raise ValueError("Each owner signature must contain exactly 65 bytes in hex.")
        signature = bytes.fromhex(value)
        if signature[-1] not in (27, 28):
            raise ValueError("Each owner signature must end in 1b or 1c (27 or 28).")
        if owner in signatures or signature in seen:
            raise ValueError("Give each owner and signature only once.")
        signatures[owner] = signature
        seen.add(signature)
    return b"".join(signatures[owner] for owner in sorted(signatures))


def _calldata(digest: bytes, signature: bytes) -> str:
    # Two head words, then the dynamic bytes length and right-padded content.
    args = digest + _word(64) + _word(len(signature)) + signature + bytes(-len(signature) % 32)
    return _MAGIC + args.hex()


def _safe_code(error: RpcError) -> str | None:
    # Only print the code, never an untrusted RPC message or URL.
    data = error.data
    if isinstance(data, dict):
        data = data.get("data", data.get("message"))
    for text in (error.message, data):
        if isinstance(text, str):
            match = re.search(r"\bGS[0-9]{3}\b", text)
            if match:
                return match[0]
            # ABI Error(string) with a five-byte Safe reason.
            prefix = "0x08c379a0" + (_word(32) + _word(5)).hex()
            match = re.search(prefix + r"(4753(?:3[0-9]){3})", text, re.IGNORECASE)
            if match:
                return bytes.fromhex(match[1]).decode("ascii")
    return None


def _accepted(rpc: Rpc, safe: str, calldata: str, *, control: bool) -> bool:
    try:
        result = rpc.eth_call(safe, calldata)
    except RpcError as error:
        code = _safe_code(error)
        reverted = (
            code
            or error.code == 3
            or re.search(r"\brevert(?:ed)?\b", error.message, re.I)
            or isinstance(error.data, str)
            and error.data.startswith("0x08c379a0")
        )
        if not reverted:
            raise
        if control:
            return False
        reason = f" ({code})" if code else ""
        raise ValueError(f"The Safe rejected the signatures{reason}.") from None
    if not isinstance(result, str) or not re.fullmatch(r"0x[0-9a-fA-F]{8}(?:0{56})?", result):
        raise ValueError("The RPC returned an unreadable Safe signature result.")
    return result[:10].lower() == _MAGIC


def verify(rpc: Rpc, safe: str, chain_id: int, digest: bytes, signature: bytes) -> None:
    """Check both calls on the same endpoint at the client's default latest block."""
    if rpc.chain_id() != chain_id:
        raise ValueError("The RPC network does not match the file's chain ID.")
    # Change the first signature, as the Safe may ignore extra signatures at the end.
    damaged = bytes([signature[0] ^ 1]) + signature[1:]
    if _accepted(rpc, safe, _calldata(digest, damaged), control=True):
        raise ValueError("The Safe accepted a damaged signature, so the check can't be trusted.")
    if not _accepted(rpc, safe, _calldata(digest, signature), control=False):
        raise ValueError("The Safe did not accept the signatures.")
