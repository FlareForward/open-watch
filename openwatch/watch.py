"""Repeat the key check and compare each read with a saved receipt."""

import argparse
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import sys
import time
from urllib.parse import urlsplit, SplitResult

from . import __version__, check_keys
from .chains import CHAINS
from .contract_list import read_json
from .receipt import Receipt
from .rpc import Rpc, RpcError


def _url(value: str, *, webhook=False) -> SplitResult:
    parsed = urlsplit(value)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.port == 0
        or any(c.isspace() or not c.isprintable() for c in value)
    ):
        raise ValueError
    if webhook:
        if parsed.username is not None or parsed.fragment:
            raise ValueError
        if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1"):
            raise ValueError
    return parsed


def _read(rpc: Rpc, chain: str, address: str) -> Receipt | None:
    config = CHAINS[chain]
    try:
        result = check_keys.run_check(
            address, rpc, chain, chain_config=config, check_explorer=False
        )
    except (RpcError, check_keys.NoContractCodeError, ValueError, OSError):
        return None
    live = result.receipt
    if live.answer.color == "GRAY" or live.subject.chain_id != config["chain_id"]:
        return None
    return live


def _signers(receipt: Receipt) -> str:
    control = receipt.control
    if control.signers_required is None:
        return "none"
    return f"{control.signers_required} of {control.signers_total}"


def _changes(old: Receipt, new: Receipt) -> str:
    changes = []

    def compare(label, before, after):
        if before != after:
            changes.append(f"{label} {before} -> {after}")

    compare("controller", old.control.controller, new.control.controller)
    compare("implementation code", old.code.implementation_code_sha256,
            new.code.implementation_code_sha256)
    compare("proxy code", old.code.proxy_code_sha256, new.code.proxy_code_sha256)
    compare("control kind", old.control.kind, new.control.kind)
    compare("delay (seconds)", old.control.delay_seconds, new.control.delay_seconds)
    compare("signers", _signers(old), _signers(new))
    # Other fields in receipt_id can change even when those six stay the same.
    compare("implementation address", old.code.implementation, new.code.implementation)
    compare("proxy kind", old.code.proxy_kind, new.code.proxy_kind)
    compare("admin", old.control.admin, new.control.admin)
    compare("control path", old.control.path, new.control.path)
    compare("pending", old.control.pending, new.control.pending)
    compare("decided by", old.control.decided_by, new.control.decided_by)
    return ", ".join(changes)


def _post(url: SplitResult, body: dict) -> None:
    # A direct POST never forwards the token to a redirect target.
    connection = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    client = connection(url.hostname, url.port, timeout=10)
    path = url.path or "/"
    if url.query:
        path += "?" + url.query
    headers = {"Content-Type": "application/json", "User-Agent": f"openwatch/{__version__}"}
    token = os.getenv("OPENWATCH_HEARTBEAT_TOKEN")
    if token is not None:
        if "\r" in token or "\n" in token:
            raise ValueError("Invalid header.")
        headers["X-OpenWatch-Token"] = token
    try:
        client.request("POST", path, body=json.dumps(body).encode("utf-8"), headers=headers)
        with client.getresponse() as response:
            if not 200 <= response.status < 300:
                raise OSError("Webhook rejected the report.")
    finally:
        client.close()


def _round(rpc: Rpc, chain: str, saved: Receipt, webhook: SplitResult | None) -> int:
    address = saved.subject.address
    live = _read(rpc, chain, address)
    saved_id = saved.receipt_id()
    live_id = live.receipt_id() if live else None
    if live is None:
        utc = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        block = 0
        status, message, code = "unreadable", "could not read the chain", 3
    else:
        utc, block = live.read_at.utc, live.read_at.block
        if live_id == saved_id:
            status, message, code = "unchanged", "unchanged", 0
        else:
            status, message, code = "changed", "CHANGED: " + _changes(saved, live), 1
    print(f"{utc} block {block} {message}", flush=True)

    if webhook and live is None:
        # The door needs a real block at or after the receipt's; a watcher that
        # could not read the chain reports nothing and the record's own read decides.
        print("No heartbeat sent: the chain could not be read.", file=sys.stderr)
    elif webhook:
        # Exactly the six fields the public record's heartbeat door accepts.
        body = {
            "chain_id": saved.subject.chain_id,
            "address": address,
            "receipt_id": saved_id,
            "read_at": {"utc": utc, "block": block},
            "control": {"controller": live.control.controller},
            "code": {
                "implementation_code_sha256": live.code.implementation_code_sha256,
                "proxy_code_sha256": live.code.proxy_code_sha256,
            },
        }
        try:
            _post(webhook, body)
        except (http.client.HTTPException, OSError, ValueError, OverflowError):
            # Exception text may include header values.
            print("Could not send the webhook.", file=sys.stderr)
    return code


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", choices=sorted(CHAINS), required=True)
    parser.add_argument("address")
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--rpc", help="use this RPC URL for the chain read")
    parser.add_argument("--every", type=int, default=3600, help="seconds between reads, at least 60")
    parser.add_argument("--once", action="store_true", help="check once and exit")
    parser.add_argument("--webhook", help="send a report to this URL after every read")
    args = parser.parse_args(argv)
    if args.every < 60:
        print("Wait at least 60 seconds between reads.", file=sys.stderr)
        return 2
    try:
        saved = Receipt.from_dict(read_json(args.receipt))
    except (ValueError, RecursionError):
        print("Choose a valid Open Watch receipt.", file=sys.stderr)
        return 2
    config = CHAINS[args.chain]
    if saved.subject.chain_id != config["chain_id"] or saved.subject.address != args.address.lower():
        print("The chain number and address must match the receipt.", file=sys.stderr)
        return 2
    rpc_url = config["rpc"] if args.rpc is None else args.rpc
    try:
        _url(rpc_url)
    except ValueError:
        print("Use an HTTP or HTTPS URL for the RPC.", file=sys.stderr)
        return 2
    try:
        webhook = _url(args.webhook, webhook=True) if args.webhook is not None else None
    except ValueError:
        print("Use an HTTPS webhook URL, or HTTP on localhost or 127.0.0.1.", file=sys.stderr)
        return 2
    rpc = Rpc(rpc_url)
    try:
        while True:
            code = _round(rpc, args.chain, saved, webhook)
            if args.once:
                return code
            time.sleep(args.every)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
