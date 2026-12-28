"""Show what to sign, prepare a Safe message or attach a signature."""

from dataclasses import dataclass, field, replace
from datetime import date, datetime, timezone
import json
from pathlib import Path
import shlex
import sys
from urllib.parse import urlsplit

from . import safe
from .bundle import Bundle
from .chains import CHAINS
from .contract_list import ADDRESS_INPUT, ContractList, read_json
from .post import MAX_BUNDLE_BODY_BYTES, request_body
from .receipt import Receipt, Signature
from .rpc import Rpc, RpcError


@dataclass
class _Options:
    file: Path | None
    chain_id: int | None = None
    practice_date: date | None = None
    signer: str | None = None
    signature: str | None = None
    scheme: str = "eip191"
    safe: str | None = None
    typed_data: Path | None = None
    combine: list[str] = field(default_factory=list)
    rpc: list[str] = field(default_factory=list)
    out: Path | None = None
    force: bool = False


def _parse(argv: list[str]) -> _Options:
    # Keep even option parsing offline. argparse consults the environment for
    # terminal width, colors and language, including on a normal signing run.
    if not argv or (argv[0].startswith("-") and argv[0] != "--practice"):
        raise ValueError("Start with a receipt, a contract list, a bundle or --practice.")
    options = _Options(None if argv[0] == "--practice" else Path(argv[0]))
    seen = set()
    index = 1
    while index < len(argv):
        name, separator, value = argv[index].partition("=")
        index += 1
        if name in seen and name != "--rpc":
            raise ValueError("Give each signing option only once, except --rpc.")
        seen.add(name)
        if name == "--force" and not separator:
            options.force = True
            continue
        if name not in ("--signer", "--signature", "--scheme", "--out", "--safe",
                        "--typed-data", "--combine", "--rpc", "--chain-id", "--date"):
            raise ValueError("Check the signing options with --help.")
        if not separator and index < len(argv):
            value = argv[index]
            index += 1
        if not value or value.startswith("--"):
            raise ValueError(f"Give a value for {name}.")
        if name == "--chain-id":
            if not (value.isascii() and value.isdecimal() and len(value) <= 78
                    and 0 < int(value) < 1 << 256):
                raise ValueError("Give a positive chain ID that fits in 256 bits.")
            options.chain_id = int(value)
        elif name == "--date":
            try:
                options.practice_date = date.fromisoformat(value)
                if options.practice_date.isoformat() != value:
                    raise ValueError
            except ValueError:
                raise ValueError("Give a valid UTC date in YYYY-MM-DD format.") from None
        elif name == "--out":
            options.out = Path(value)
        elif name == "--typed-data":
            options.typed_data = Path(value)
        elif name == "--combine":
            options.combine.append(value)
            while index < len(argv) and not argv[index].startswith("--"):
                options.combine.append(argv[index])
                index += 1
        elif name == "--rpc":
            options.rpc.append(value)
        elif name == "--safe":
            if not ADDRESS_INPUT.fullmatch(value):
                raise ValueError("The Safe must be 0x followed by 40 hexadecimal characters.")
            options.safe = value.lower()
        elif name == "--scheme":
            options.scheme = value
        elif name == "--signer":
            options.signer = value
        else:
            options.signature = value

    if options.file is None:
        if not options.safe or options.chain_id is None:
            raise ValueError("Give both --safe and --chain-id for practice.")
        if options.out or (options.combine and options.force):
            raise ValueError("Practice saves only the typed data. Leave out --out "
                             "and use --force only with --typed-data.")
    elif seen & {"--chain-id", "--date"}:
        raise ValueError("Use --chain-id and --date only with --practice.")

    if options.safe:
        if seen & {"--signer", "--signature", "--scheme"}:
            raise ValueError("Use --safe separately from --signer, --signature and --scheme.")
        if bool(options.typed_data) == bool(options.combine):
            raise ValueError("With --safe, choose either --typed-data or --combine.")
        if options.typed_data and (options.rpc or options.out):
            raise ValueError("Use --rpc and --out only when combining Safe signatures.")
    elif options.typed_data or options.combine or options.rpc:
        raise ValueError("Give --safe with --typed-data or --combine.")
    elif seen and (options.signer is None or options.signature is None):
        raise ValueError("Provide both --signer and --signature to save a signed file.")
    return options


def _load(path: Path) -> Receipt | ContractList | Bundle:
    data = read_json(path)
    if isinstance(data, dict):
        if "receipt_version" in data:
            return Receipt.from_dict(data)
        if "list_version" in data:
            return ContractList.from_dict(data)
        if "bundle_version" in data:
            return Bundle.from_dict(data)
    raise ValueError("Choose an Open Watch receipt, contract list or bundle.")


def _owner_steps(output: Path) -> None:
    path = shlex.quote(str(output))
    print("First, find the path of your owner account on your device, and check it.")
    print("cast wallet address --ledger --mnemonic-derivation-path \"PATH\"")
    print("Always give the path. Without it, the device uses its first account, "
          "which may not be your owner.")
    print("Trezor, MetaMask and most wallets: PATH is m/44'/60'/0'/0/N, where N is the "
          "account number minus 1. Account 5 is m/44'/60'/0'/0/4.")
    print("Ledger Live: PATH is m/44'/60'/N'/0/0. Account 1 is m/44'/60'/0'/0/0.")
    print("It must print your owner address. If it does not, stop and find the right path.")
    print("Then sign with the same device and the same path.")
    print(f"cast wallet sign --ledger --mnemonic-derivation-path \"PATH\" --data --from-file {path}")
    print("On a Ledger, cast 1.5.1 failed this step in practice with APDU error 6700 (Wrong length). If you see that, have a Trezor owner sign instead.")
    print("For a Trezor, cast cannot sign this message. Use Trezor's own tool, trezorctl, "
          "and write each ' in the path as h:")
    print("trezorctl ethereum get-address -n \"m/44h/60h/0h/0/N\"")
    print(f"trezorctl ethereum sign-typed-data -n \"m/44h/60h/0h/0/N\" {path}")
    print("To open a browser wallet such as Rabby instead (not yet tested on Flare), "
          f"run cast wallet sign --browser --data --from-file {path}")
    print("Before signing, check the owner address and compare the message or hash on your device "
          "with the one Open Watch printed.")
    print("Send back only the signature it prints.")


def _safe_help() -> None:
    print("For a Safe, replace FILE with your file and SAFE with the Safe address.")
    print("1. Review FILE and create the typed data on each owner's machine.")
    print("python3 -m openwatch.sign FILE --safe SAFE --typed-data message.json")
    print("2. Check your address and sign the message.")
    _owner_steps(Path("message.json"))
    print("3. Combine one OWNER:SIG per signing owner and check with every RPC you give.")
    print("python3 -m openwatch.sign FILE --safe SAFE --combine OWNER:SIG [OWNER:SIG ...] "
          "[--rpc URL ...] [--out PATH] [--force]")
    print("Repeat --rpc URL to check another endpoint. Without --rpc the check uses Flare.")
    print("If the Safe already approved the message on chain with signMessage, "
          "use --signer SAFE --signature 0x --scheme eip1271.")
    print("To practice without a file, replace N with the chain ID. Use 14 for Flare.")
    print("python3 -m openwatch.sign --practice --safe SAFE --chain-id N --typed-data practice.json")
    print("python3 -m openwatch.sign --practice --safe SAFE --chain-id N --combine OWNER:SIG "
          "[OWNER:SIG ...] --rpc URL")
    print("Both commands use today's UTC date unless you give --date YYYY-MM-DD.")
    print("A practice signature is never posted and never earns a badge.")


def _instructions(message: str) -> None:
    print(message)
    print("For one wallet, sign this exact text with its sign message feature.")
    print(f'cast wallet sign --ledger "{message}"')
    print("Run this command again with --signer and --signature. This tool never needs your key.")
    _safe_help()


def _write(output: Path, data: str, force: bool) -> None:
    try:
        with output.open("w" if force else "x", encoding="utf-8") as target:
            target.write(data + "\n")
    except FileExistsError:
        raise ValueError("The output file already exists, use --force to replace it.") from None
    except OSError:
        raise ValueError("Could not write the output file.") from None


def _device_message(address: str, chain_id: int, digest: bytes) -> None:
    print(f"Your device will ask you to sign a Safe message on chain {chain_id} "
          f"for the Safe {address}, with message 0x{digest.hex()}. "
          "This is a message, not a transaction: no gas, and nothing moves.")


def _prepare(args: _Options, chain_id: int, digest: bytes) -> None:
    output = args.typed_data
    data, message_hash = safe.typed_data(args.safe, chain_id, digest)
    if args.file is not None and output.exists() and output.samefile(args.file):
        raise ValueError("Choose a different file for the typed data.")
    _write(output, json.dumps(data, indent=2), args.force)
    print(f"Safe message hash: {message_hash}")
    _device_message(args.safe, chain_id, digest)
    if args.file is not None:
        print("Review the original file and prepare the typed data on your own machine.")
    _owner_steps(output)


def _checked_signature(args: _Options, chain_id: int, digest: bytes) -> Signature:
    combined = safe.combine(args.combine)
    for url in args.rpc or [CHAINS["flare"]["rpc"]]:
        try:
            parsed = urlsplit(url)
            if (parsed.scheme not in ("http", "https") or not parsed.hostname
                    or parsed.port == 0 or any(c.isspace() for c in url)):
                raise ValueError
        except ValueError:
            raise ValueError("Give an HTTP or HTTPS RPC URL with a host.") from None
        try:
            safe.verify(Rpc(url), args.safe, chain_id, digest, combined)
        except (RpcError, RecursionError, OSError, UnicodeError):
            raise ValueError("Could not check the Safe on every RPC, so nothing was attached.") from None
    return Signature("eip1271", args.safe, "0x" + combined.hex())


def _manual_signature(args: _Options) -> Signature:
    if not ADDRESS_INPUT.fullmatch(args.signer):
        raise ValueError("The signer must be 0x followed by 40 hexadecimal characters.")
    if not args.signature.startswith("0x"):
        raise ValueError("The signature must start with 0x.")
    return Signature(args.scheme, args.signer.lower(), args.signature.lower())


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv in (["-h"], ["--help"]):
        print(__doc__)
        print("python3 -m openwatch.sign FILE [--signer ADDRESS --signature VALUE "
              "[--scheme eip191|eip1271] [--out FILE] [--force]]")
        _safe_help()
        return 0
    try:
        args = _parse(argv)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    try:
        document = _load(args.file) if args.file is not None else None
    except (ValueError, RecursionError):
        print("Choose a valid Open Watch receipt, contract list or bundle.", file=sys.stderr)
        return 2

    try:
        if isinstance(document, Bundle) and (args.safe or args.scheme == "eip1271"):
            controller = document.controller()
            if controller is not None and controller != (args.safe or (args.signer or "").lower()):
                raise ValueError(f"This bundle was made for {controller}, not this Safe.")
        if args.safe:
            if document is None:
                chain_id = args.chain_id
                day = args.practice_date or datetime.now(timezone.utc).date()
                message = f"Open Watch practice signature {day.isoformat()}"
                print(message)
                print("A practice signature is never posted and never earns a badge.")
            else:
                chain_id = document.subject.chain_id if isinstance(document, Receipt) else document.chain_id
                message = document.signing_message()
            digest = safe.message_hash(message)
            if args.typed_data:
                _prepare(args, chain_id, digest)
                return 0
            signature = _checked_signature(args, chain_id, digest)
            _device_message(args.safe, chain_id, digest)
            if document is None:
                print("Practice passed")
                return 0
        elif args.signer:
            signature = _manual_signature(args)
        else:
            _instructions(document.signing_message())
            return 0

        signed = replace(document, signature=signature)
        output = args.out or args.file.with_name(args.file.stem + ".signed.json")
        data = signed.to_json()
        if isinstance(signed, Bundle) and len(request_body("bundle", signed)) > MAX_BUNDLE_BODY_BYTES:
            raise ValueError("This bundle is too large to send with its signature; make two smaller bundles.")
        _write(output, data, args.force)
    except OSError:
        print("Could not write the output file.", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2

    if isinstance(document, Receipt) and signature.signer != document.control.controller:
        print("Warning: The signer differs from the controller, so the public record "
              "will not count it as signed by the controller.", file=sys.stderr)
    print(output)
    if args.combine:
        print("Signed file written. The Safe accepted the signatures on every RPC checked.")
    else:
        print("Signed file written. The public record checks the signature against the chain. "
              "This tool checked only its format.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
