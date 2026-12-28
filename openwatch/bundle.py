"""Make one bundle of unsigned receipts for a team to sign."""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
import hashlib
import json
import sys

from .receipt import HASH_RE, Receipt, Signature, validate_chain, validate_signature, validate_utc


MAX_ITEMS = 20
MAX_BYTES = 30000
NO_CONTROLLER = "Only contracts with no upgrade path can be in a bundle without a controller."
TOO_MANY = (f"The record takes at most {MAX_ITEMS} contracts per bundle. "
            "Make another bundle for the rest.")


def _check_count(items):
    if not isinstance(items, list) or not items:
        raise ValueError("Include at least one receipt in the bundle.")
    if len(items) > MAX_ITEMS:
        raise ValueError(TOO_MANY)


@dataclass(frozen=True)
class Bundle:
    bundle_version: int
    chain: str
    chain_id: int
    list_digest: str
    receipts: list[Receipt]
    made_utc: str
    signature: Signature | None

    def to_dict(self) -> dict:
        return {
            "bundle_version": self.bundle_version,
            "chain": self.chain,
            "chain_id": self.chain_id,
            "list_digest": self.list_digest,
            "receipts": [receipt.to_dict() for receipt in self.receipts],
            "made_utc": self.made_utc,
            "signature": None if self.signature is None else asdict(self.signature),
        }

    def to_json(self) -> str:
        self.validate()
        return json.dumps(self.to_dict(), separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: dict) -> "Bundle":
        if not isinstance(data, dict) or set(data) != {field.name for field in fields(cls)}:
            raise ValueError("The bundle has missing or unexpected fields.")
        values = data.copy()
        _check_count(values["receipts"])
        values["receipts"] = [Receipt.from_dict(item) for item in values["receipts"]]
        signature = values["signature"]
        if signature is not None:
            if not isinstance(signature, dict) or set(signature) != {"scheme", "signer", "value"}:
                raise ValueError("The signature needs a scheme, signer and value.")
            values["signature"] = Signature(**signature)
        result = cls(**values)
        result.validate()
        return result

    def controller(self) -> str | None:
        return next((r.control.controller for r in self.receipts if r.control.controller), None)

    def _canonical(self) -> bytes:
        data = self.to_dict()
        data["signature"] = None
        return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def validate(self) -> None:
        if type(self.bundle_version) is not int or self.bundle_version != 1:
            raise ValueError("Bundle version must be 1.")
        validate_chain(self.chain, self.chain_id)
        if not isinstance(self.list_digest, str) or not HASH_RE.fullmatch(self.list_digest):
            raise ValueError("The list digest must be 64 lowercase hexadecimal characters.")
        _check_count(self.receipts)
        previous = ""
        controller = None
        for receipt in self.receipts:
            if not isinstance(receipt, Receipt):
                raise ValueError("Each item in the bundle must be a receipt.")
            receipt.validate()
            subject = receipt.subject
            if subject.chain != self.chain or subject.chain_id != self.chain_id:
                raise ValueError("Each receipt must be on the bundle's chain.")
            if receipt.signature is not None:
                raise ValueError("Receipts inside a bundle are unsigned; the bundle carries the signature.")
            if subject.address <= previous:
                raise ValueError("Sort receipts by address and include each address only once.")
            previous = subject.address
            if receipt.answer.color == "GRAY":
                raise ValueError("A bundle cannot include a GRAY receipt.")
            if receipt.control.controller is None:
                if receipt.control.kind != "none":
                    raise ValueError(NO_CONTROLLER)
            else:
                if controller is not None and controller != receipt.control.controller:
                    raise ValueError("Make a separate bundle for each signer.")
                controller = receipt.control.controller
        validate_utc(self.made_utc, "The bundle date must be a UTC time in whole seconds ending in Z.")
        validate_signature(self.signature)
        if self.signature is not None and controller is not None and self.signature.signer != controller:
            raise ValueError("The signer must be the controller of the contracts in this bundle.")
        if len(self._canonical()) > MAX_BYTES:
            raise ValueError("This bundle is too large, so make two smaller bundles.")

    def signing_digest(self) -> str:
        self.validate()
        return hashlib.sha256(self._canonical()).hexdigest()

    def signing_message(self) -> str:
        return "Open Watch bundle v1 " + self.signing_digest()


# Keep the shared reader above usable with receipt.py alone.
def _sources(args, contracts):
    from .contract_list import _from_args, _from_file

    if args.source:
        try:
            sources = _from_file(args.source, args.key)
        except ValueError:
            raise ValueError("Use a valid JSON deployment file and avoid example or test files.") from None
    elif args.address:
        sources = _from_args(args.address)
    else:
        sources = dict.fromkeys(contracts.live, "list")
    if not sources:
        raise ValueError("No contract addresses were found. Check the file or use --key.")
    if len(sources) > MAX_ITEMS:
        raise ValueError(TOO_MANY)
    for address in sources:
        if address not in contracts.live:
            reason = "retired" if address in contracts.retired else "not"
            raise ValueError(f"{address} is {reason} on the signed list.")
    return sources


def _read_receipts(sources, signer, rpc, chain):
    from . import check_keys
    from .chains import CHAINS
    from .rpc import RpcError

    receipts = []
    errors = []
    wrong_signer = False
    for address in sorted(sources):
        try:
            receipt = check_keys.run_check(
                address, rpc, chain, chain_config=CHAINS[chain], check_explorer=False
            ).receipt
        except check_keys.NoContractCodeError:
            errors.append(f"{address} has no contract code on this chain.")
            continue
        except (RpcError, ValueError, OSError, RecursionError):
            errors.append(f"{address} could not be read because of an RPC error.")
            continue
        controller = receipt.control.controller
        if receipt.answer.color == "GRAY":
            errors.append(f"{address} GRAY. This contract could not be read on this chain.")
        elif controller is None and receipt.control.kind != "none":
            errors.append(f"{address} {receipt.answer.color} {receipt.answer.sentence} {NO_CONTROLLER}")
        elif controller is not None and controller != signer:
            errors.append(f"{address} is controlled by {controller}.")
            wrong_signer = True
        else:
            receipts.append(receipt)
    if wrong_signer:
        errors.append("Make a separate bundle for each signer.")
    if errors:
        raise ValueError("\n".join(errors))
    return receipts


def main(argv=None) -> int:
    import argparse
    from pathlib import Path
    import shlex

    from .chains import CHAINS
    from .contract_list import ADDRESS_INPUT, ContractList, read_json
    from .rpc import Rpc, RpcError
    from .sign import _write

    parser = argparse.ArgumentParser(description=__doc__)
    make = parser.add_subparsers(required=True).add_parser("make")
    make.add_argument("--chain", required=True, choices=sorted(CHAINS))
    make.add_argument("--signer", required=True, metavar="ADDRESS")
    make.add_argument("--list", required=True, type=Path, metavar="LIST_FILE")
    source = make.add_mutually_exclusive_group()
    source.add_argument("--address", action="extend", nargs="+")
    source.add_argument("--from", dest="source", type=Path, metavar="FILE")
    make.add_argument("--key", metavar="NAME")
    make.add_argument("--rpc", metavar="URL")
    make.add_argument("--out", required=True, type=Path)
    make.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.key is not None and not args.source:
            raise ValueError("Use --key only with --from.")
        if args.key is None:
            args.key = "address"
        if not ADDRESS_INPUT.fullmatch(args.signer):
            raise ValueError("The signer must be 0x followed by 40 hexadecimal characters.")
        signer = args.signer.lower()
        try:
            contracts = ContractList.from_dict(read_json(args.list))
        except ValueError:
            raise ValueError("Could not read the list file as an Open Watch list.") from None
        if contracts.signature is None:
            raise ValueError("Use the signed list the record accepted.")
        if contracts.chain != args.chain:
            raise ValueError("Choose the chain on the signed list.")
        sources = _sources(args, contracts)
        if args.out.is_dir():
            raise ValueError("Choose an output file instead of a folder.")
        if args.out.exists():
            if any(args.out.samefile(path) for path in (args.list, args.source) if path):
                raise ValueError("Choose a different output file to keep the source intact.")
            if not args.force:
                raise ValueError("The output file already exists, use --force to replace it.")
        rpc = Rpc(args.rpc or CHAINS[args.chain]["rpc"])
        receipts = _read_receipts(sources, signer, rpc, args.chain)
        bundle = Bundle(
            1, args.chain, contracts.chain_id, contracts.signing_digest(), receipts,
            datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"), None,
        )
        _write(args.out, bundle.to_json(), args.force)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (RpcError, OSError, RuntimeError):
        print("Could not read the inputs or write the bundle.", file=sys.stderr)
        return 2
    for receipt in receipts:
        address = receipt.subject.address
        source = "".join(c if c.isprintable() else " " for c in sources[address])
        print(address, source, receipt.answer.color, receipt.answer.sentence)
    print(f"Bundle of {len(receipts)} contracts for signer {signer}. "
          f"Next: python3 -m openwatch.sign {shlex.quote(str(args.out))} ...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
