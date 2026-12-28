"""Make a team's public list of live and retired contracts."""

import argparse
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

from .chains import CHAINS
from .receipt import ADDRESS_RE, Signature, validate_chain, validate_signature, validate_utc


ADDRESS_INPUT = re.compile(r"0x[0-9a-fA-F]{40}")
BLOCKED_PATH = re.compile(
    r"\.env|(?:^|[^a-z])(?:examples?|tests?|mocks?|fixtures?|samples?)(?:[^a-z]|$)", re.IGNORECASE
)
ZERO_ADDRESS = "0x" + "0" * 40


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("The JSON file contains a repeated field name.")
        result[key] = value
    return result


def read_json(path: Path):
    """Reject ambiguous input before selecting addresses or signing a file."""
    try:
        with path.open(encoding="utf-8") as source:
            return json.load(source, object_pairs_hook=_unique_fields)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("Could not read the file as JSON.") from None


@dataclass(frozen=True)
class ContractList:
    list_version: int
    chain: str
    chain_id: int
    project: str
    live: list[str]
    retired: list[str]
    made_utc: str
    signature: Signature | None

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        self.validate()
        return json.dumps(self.to_dict(), separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: dict) -> "ContractList":
        if not isinstance(data, dict) or set(data) != {field.name for field in fields(cls)}:
            raise ValueError("The contract list has missing or unexpected fields.")
        values = data.copy()
        signature = values["signature"]
        if signature is not None:
            if not isinstance(signature, dict) or set(signature) != {"scheme", "signer", "value"}:
                raise ValueError("The signature needs a scheme, signer and value.")
            values["signature"] = Signature(**signature)
        result = cls(**values)
        result.validate()
        return result

    def validate(self) -> None:
        if type(self.list_version) is not int or self.list_version != 1:
            raise ValueError("Contract list version must be 1.")
        validate_chain(self.chain, self.chain_id)
        if (
            not isinstance(self.project, str)
            or not 1 <= len(self.project) <= 80
            or not self.project.isprintable()
        ):
            raise ValueError("Use 1 to 80 printable characters for the project name.")
        for group in (self.live, self.retired):
            if (
                not isinstance(group, list)
                or any(not isinstance(a, str) or not ADDRESS_RE.fullmatch(a) for a in group)
                or group != sorted(set(group))
            ):
                raise ValueError("Use sorted lowercase addresses with no duplicates.")
        if not self.live:
            raise ValueError("Include at least one live contract address.")
        if set(self.live).intersection(self.retired):
            raise ValueError("An address cannot be both live and retired.")
        validate_utc(self.made_utc, "The list date must be a UTC time in whole seconds ending in Z.")
        validate_signature(self.signature)

    def signing_digest(self) -> str:
        self.validate()
        data = self.to_dict()
        data["signature"] = None
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def signing_message(self) -> str:
        return "Open Watch contract list v1 " + self.signing_digest()


def _addresses(value, path="$", key_name=None, last_key=None):
    if isinstance(value, dict):
        for key, item in value.items():
            suffix = "." + key if key.isidentifier() else "[" + json.dumps(key) + "]"
            yield from _addresses(item, path + suffix, key_name, key)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _addresses(item, f"{path}[{index}]", key_name, last_key)
    elif isinstance(value, str) and ADDRESS_INPUT.fullmatch(value):
        if value.lower() == ZERO_ADDRESS:
            return
        if key_name != "*" and (last_key is None or last_key.lower() != key_name.lower()):
            return
        yield value.lower(), path


def _from_file(path: Path, key_name: str = "address") -> dict[str, str]:
    if BLOCKED_PATH.search(str(path.absolute())) or BLOCKED_PATH.search(str(path.resolve())):
        raise ValueError("Addresses from example or test files are never used.")
    sources = {}
    for address, location in _addresses(read_json(path), key_name=key_name):
        sources.setdefault(address, f"{path.name}:{location}")
    return sources


def _from_args(addresses: list[str]) -> dict[str, str]:
    if any(not ADDRESS_INPUT.fullmatch(address) for address in addresses):
        raise ValueError("Each address must be 0x followed by 40 hexadecimal characters.")
    return {address.lower(): "command line" for address in addresses}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    make = parser.add_subparsers(required=True).add_parser("make")
    make.add_argument("--chain", required=True, choices=sorted(CHAINS))
    make.add_argument("--project", required=True)
    source = make.add_mutually_exclusive_group(required=True)
    source.add_argument("--address", action="extend", nargs="+")
    source.add_argument("--from", dest="source", type=Path, metavar="FILE")
    make.add_argument(
        "--key",
        default="address",
        help='with --from, take only values stored under this key name (default "address"; "*" takes every address)',
    )
    make.add_argument("--retired", action="extend", nargs="+", default=[])
    make.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        live = _from_file(args.source, args.key) if args.source else _from_args(args.address)
        if not live:
            raise ValueError("No contract addresses were found. Check the file, or name the key that holds them with --key.")
        if ZERO_ADDRESS in live:
            raise ValueError("The zero address is not a contract and cannot be on the list.")
        retired = _from_args(args.retired)
        contracts = ContractList(
            list_version=1,
            chain=args.chain,
            chain_id=CHAINS[args.chain]["chain_id"],
            project=args.project,
            live=sorted(live),
            retired=sorted(retired),
            made_utc=datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            signature=None,
        )
        data = contracts.to_json()
        if args.source and args.out.exists() and args.out.samefile(args.source):
            raise ValueError("Choose a different output file to keep the source intact.")
        args.out.write_text(data + "\n", encoding="utf-8")
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (OSError, RuntimeError):
        print("Could not open the source or write the contract list.", file=sys.stderr)
        return 2
    for address in contracts.live:
        print(address, live[address])
    for address in contracts.retired:
        print(address, retired[address], "(retired)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
