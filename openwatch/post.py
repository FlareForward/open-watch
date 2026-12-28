"""Send a contract list, receipts or a bundle to a public record."""

import http.client
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import time
from urllib.parse import SplitResult, urlsplit

from .bundle import Bundle
from .contract_list import ContractList, read_json
from .receipt import Receipt


MAX_RESPONSE_BYTES = 64 * 1024
# The record reads every contract in a bundle or list before it replies, so
# those wait longer than a single receipt. The record answers 503 with nothing
# recorded when its own reply budget runs out, which is safe to resend.
TIMEOUT = 30
LIST_TIMEOUT = 90
BUNDLE_TIMEOUT = 300
MAX_BUNDLE_BODY_BYTES = 32 * 1024
ROUTES = {
    "list": "/api/openwatch/lists",
    "receipt": "/api/openwatch/receipts",
    "bundle": "/api/openwatch/bundles",
}
MODELS = {"list": ContractList, "receipt": Receipt, "bundle": Bundle}
RETRY_DELAYS = (5, 20)
REPOST_REASON = "This signature is already on record."
ERRORS = {
    400: "The record refused it.",
    401: "The watcher token was wrong or missing.",
    403: "The record could not confirm the signer controls these contracts.",
    409: "The record refused it.",
    429: "Too many sends.",
    503: "The record could not read the chain or is busy, so nothing was recorded.",
}


def _base(value: str) -> SplitResult:
    try:
        url = urlsplit(value)
        if (
            url.hostname
            and url.port != 0
            and url.username is None
            and not any(c.isspace() or not c.isprintable() or c in "?#\\" for c in value)
            and (url.scheme == "https" or (
                url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1")
            ))
        ):
            return url
    except ValueError:
        pass
    raise ValueError("Use an HTTPS base URL, or HTTP on localhost, 127.0.0.1 or [::1].")


def _parse(argv):
    # As in sign.py, avoid argparse's environment lookups.
    if not argv or argv[0] not in ROUTES:
        raise ValueError("Choose list, receipt or bundle and give the files to send.")
    kind = argv[0]
    files = []
    options = {}
    args = iter(argv[1:])
    for arg in args:
        if not arg.startswith("-"):
            files.append(Path(arg))
            continue
        name, equals, value = arg.partition("=")
        if name in options:
            raise ValueError("Give each option only once.")
        if name == "--unsigned" and not equals:
            options[name] = True
        elif name in ("--to", "--token-out"):
            if not equals:
                value = next(args, "")
            if not value or value.startswith("--"):
                raise ValueError(f"Give a value for {name}.")
            options[name] = value
        else:
            raise ValueError("Check the sending options with --help.")
    if kind == "list" and len(files) != 1:
        raise ValueError("Give exactly one contract list.")
    if kind == "bundle":
        if len(files) != 1:
            raise ValueError("Give exactly one bundle.")
        if "--unsigned" in options:
            raise ValueError("Bundles cannot use --unsigned.")
        if "--token-out" not in options:
            raise ValueError("Give --token-out with a private folder so the watcher tokens are saved.")
    if not files:
        raise ValueError("Give at least one receipt.")
    if "--to" not in options:
        raise ValueError("Give the record's base URL with --to.")
    output = Path(options["--token-out"]) if "--token-out" in options else None
    if output is not None:
        if kind == "list" and output.is_dir():
            raise ValueError("Give a file path for the list token.")
        if kind == "receipt" and output.exists() and not output.is_dir():
            raise ValueError("Give a folder for receipt tokens.")
    return kind, files, _base(options["--to"]), output, "--unsigned" in options


def _load(kind, path, unsigned):
    try:
        document = MODELS[kind].from_dict(read_json(path))
    except (ValueError, RecursionError):
        raise ValueError(f"{path.name} is not a valid Open Watch {kind}.") from None
    if kind == "bundle" and document.signature is None:
        raise ValueError("Sign the bundle first. An unsigned bundle is never accepted.")
    if document.signature is None and not unsigned:
        raise ValueError(
            f"Sign {path.name} or use --unsigned because an unsigned result "
            "is recorded but never earns a badge."
        )
    return document


def request_body(kind, document) -> bytes:
    return json.dumps({kind: document.to_dict()}, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _prepare_token_folder(output: Path) -> None:
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=output):
        pass


class SendError(Exception):
    """A failed send. `sent` is True when the request may have reached the record."""

    def __init__(self, what: str, seconds: int, sent: bool):
        super().__init__(what)
        self.what, self.seconds, self.sent = what, seconds, sent


def _failure(exc) -> str:
    # Only the kind of failure is named: a network error's own text can
    # contain parts of the record's reply.
    if isinstance(exc, TimeoutError):
        return "the connection timed out"
    if isinstance(exc, ssl.SSLError):
        return "the secure connection failed"
    if isinstance(exc, http.client.HTTPException):
        return "the reply was cut off or malformed"
    if isinstance(exc, ConnectionError):
        return "the connection was refused or dropped"
    if isinstance(exc, OSError):
        return "a network error"
    return "the reply could not be read"


def _post(url: SplitResult, route: str, body: bytes, timeout: int = TIMEOUT) -> tuple[int, dict | None]:
    started, state = time.monotonic(), {"sent": False}
    try:
        return _exchange(url, route, body, timeout, state)
    except (http.client.HTTPException, OSError, OverflowError, ValueError) as exc:
        raise SendError(_failure(exc), round(time.monotonic() - started), state["sent"]) from None


def _exchange(url, route, body, timeout, state):
    # Direct connections do not use proxies or follow redirects. An explicit
    # client context also avoids the default context's key log setting.
    if url.scheme == "https":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs()
        client = http.client.HTTPSConnection(url.hostname, url.port or 443, timeout=timeout, context=context)
    else:
        client = http.client.HTTPConnection(url.hostname, url.port or 80, timeout=timeout)
    try:
        client.connect()
        # From here on the record may receive the request.
        state["sent"] = True
        client.request("POST", url.path.rstrip("/") + route, body,
                       {"Content-Type": "application/json"})
        with client.getresponse() as response:
            status = response.status
            if status != 201 and status not in ERRORS:
                return status, {}
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return status, None
            if response.length:
                raise http.client.IncompleteRead(raw)
    finally:
        client.close()
    try:
        reply = json.loads(raw)
    except (ValueError, RecursionError):
        reply = {}
    return status, reply if isinstance(reply, dict) else {}


def _send(url, route, body, sleep):
    # A dropped connection may mean the record already accepted the request.
    # Only an explicit temporary refusal is safe to retry.
    bundle = route == ROUTES["bundle"]
    retryable = (503,) if bundle else (429, 503)
    timeout = BUNDLE_TIMEOUT if bundle else LIST_TIMEOUT if route == ROUTES["list"] else TIMEOUT
    status, reply = _post(url, route, body, timeout)
    for delay in RETRY_DELAYS:
        if status not in retryable:
            break
        sleep(delay)
        status, reply = _post(url, route, body, timeout)
    return status, reply


def _save(output: Path, document: Receipt, token: str) -> Path:
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    subject = document.subject
    output = output / f"{subject.chain_id}_{subject.address}.token"

    def private_file(name, flags):
        return os.open(name, flags, 0o600)

    try:
        target = open(output, "x", encoding="utf-8", opener=private_file)
    except FileExistsError:
        output = output.with_name(output.name + ".new")
        target = open(output, "x", encoding="utf-8", opener=private_file)
    with target:
        target.write(token)
    return output


def _line(value: str) -> str:
    return "".join(c if c.isprintable() else " " for c in value).replace("\u2014", "-")


def _detail(reply, key, tokens=()):
    value = reply.get(key)
    token = reply.get("heartbeat_token")
    # A record might repeat the token in another field.
    if not isinstance(value, str) or (isinstance(token, str) and token and token in value):
        return ""
    cleaned = _line(value)
    if any(secret in value or secret in cleaned for secret in tokens):
        return ""
    return value


def _receipt_report(fields, document, reply, output) -> bool:
    token = reply.get("heartbeat_token")
    reason = _detail(reply, "reason")
    # Other receipts, including practice networks, can also lack a token.
    if not token and reason == REPOST_REASON:
        fields.append(reason)
        return True
    fields.append("Recorded.")
    if isinstance(reply.get("badge"), bool):
        fields.append("badge yes" if reply["badge"] else "badge no")
    if reason:
        fields.append(reason)
    entry = _detail(reply, "entry_url")
    if entry:
        fields.append(entry)
    return _save_token(fields, document, token, output) or output is None


def _save_token(fields, document, token, output):
    if not isinstance(token, str) or not token:
        return True
    if output is None:
        fields.append("A token was issued but not saved. Sign a fresh receipt to get a new one.")
        return False
    try:
        saved = _save(output, document, token)
        fields.append(f"Token saved to {saved}.")
        return True
    except FileExistsError:
        fields.append("The token was not saved because both files already exist.")
    except (OSError, ValueError):
        fields.append("Could not save the token.")
    return False


def _bundle_tokens(reply):
    # The record could echo another item's token in a reason, link or error.
    items = reply.get("items")
    records = [reply, *items] if isinstance(items, list) else [reply]
    return [row["heartbeat_token"] for row in records if isinstance(row, dict)
            and isinstance(row.get("heartbeat_token"), str) and row["heartbeat_token"]]


def _bundle_report(bundle, reply, output) -> bool:
    items = reply.get("items")
    if not isinstance(items, list):
        items = []
    # Match independently of position so a bad reply cannot strand a valid token.
    receipts = {(r.subject.address, r.receipt_id()): r for r in bundle.receipts}
    matches = []
    tokens = _bundle_tokens(reply)
    for item in items:
        if not isinstance(item, dict):
            continue
        address, receipt_id = item.get("address"), item.get("receipt_id")
        if isinstance(address, str) and isinstance(receipt_id, str):
            receipt = receipts.get((address, receipt_id))
            if receipt is not None:
                matches.append((receipt, item))

    valid = len(matches) == len(items) and [r for r, _ in matches] == bundle.receipts
    if not valid:
        print("The record's reply does not match the bundle.", flush=True)
    saved = 0
    badged = 0
    for receipt, item in matches:
        fields = [receipt.subject.address]
        if valid:
            badge = item.get("badge") is True
            badged += int(badge)
            fields.append("badge yes" if badge else "badge no")
            for key in ("reason", "entry_url"):
                detail = _detail(item, key, tokens)
                if detail:
                    fields.append(detail)
        token = item.get("heartbeat_token")
        if isinstance(token, str) and token:
            if output is not None and _save_token(fields, receipt, token, output):
                saved += 1
            else:
                fields.append("Make and sign a fresh bundle to get a new one.")
        if valid or token:
            print(_line(" ".join(fields)), flush=True)
    missing = len(tokens) - saved
    if missing:
        print(f"{missing} watcher tokens were issued but not saved. "
              "Make and sign a fresh bundle for those contracts.", flush=True)
    if valid:
        print(f"{badged} of {len(items)} contracts badged.", flush=True)
    return valid and not missing and badged == len(items)


def _report(path, document, status, reply, output) -> bool:
    if status == 201 and isinstance(document, Bundle):
        return _bundle_report(document, reply or {}, output)
    fields = [path.name, f"HTTP {status}"]
    success = False
    if status == 503 and isinstance(document, Bundle):
        fields.append("The record could not read the chain or is busy. Nothing was recorded for any contract.")
    elif status in ERRORS:
        fields.append(ERRORS[status])
    if reply is None:
        fields.append("The reply was too large to read.")
    elif status == 201 and isinstance(document, ContractList):
        block, live = reply.get("block"), reply.get("live")
        if reply.get("accepted") is True and type(block) is int and type(live) is int:
            fields.append(f"List accepted at block {block} with {live} live contracts.")
            success = True
        else:
            fields.append("The record did not confirm the list.")
    elif status == 201:
        success = _receipt_report(fields, document, reply, output)
    elif status in ERRORS:
        tokens = _bundle_tokens(reply) if isinstance(document, Bundle) else ()
        error = _detail(reply, "error", tokens)
        if error:
            fields.append(error)
    print(_line(" ".join(fields)), flush=True)
    return success


def _send_failure(kind, name, exc) -> str:
    seconds = "second" if exc.seconds == 1 else "seconds"
    if not exc.sent:
        return f"Could not send {name}: {exc.what} after {exc.seconds} {seconds}. Nothing was sent."
    text = (f"Sent {name} but got no reply from the record: {exc.what} after {exc.seconds} {seconds}. "
            "The record may have recorded it. Check its entry pages before you send it again.")
    if kind in ("bundle", "receipt"):
        text += " Sending the same signature again returns no new watcher tokens."
    return text


def main(argv=None, *, sleep=time.sleep) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if "-h" in argv or "--help" in argv:
        print(__doc__)
        print("python3 -m openwatch.post list FILE --to URL [--unsigned]")
        print("python3 -m openwatch.post bundle FILE --to URL --token-out DIR")
        print("python3 -m openwatch.post receipt FILE [FILE ...] --to URL [--token-out DIR] [--unsigned]")
        return 0
    try:
        kind, paths, url, output, unsigned = _parse(argv)
        # Validate the whole batch and send exactly what passed validation.
        documents = [_load(kind, path, unsigned) for path in paths]
    except ValueError as exc:
        print(_line(str(exc)), file=sys.stderr)
        return 2

    result = 0
    for path, document in zip(paths, documents):
        encoded = request_body(kind, document)
        if kind == "bundle":
            if len(encoded) > MAX_BUNDLE_BODY_BYTES:
                print("The signed request is too large, so make two smaller bundles.", file=sys.stderr)
                return 2
            try:
                _prepare_token_folder(output)
            except (OSError, ValueError):
                print("Could not create or write to the watcher token folder.", file=sys.stderr)
                return 2
        if kind == "bundle":
            print(_line(f"Sending {len(document.receipts)} contracts. The record checks each one before it "
                        "replies, so this can take a few minutes."), file=sys.stderr, flush=True)
        try:
            status, reply = _send(url, ROUTES[kind], encoded, sleep)
        except SendError as exc:
            print(_line(_send_failure(kind, path.name, exc)), file=sys.stderr)
            return 1
        if not _report(path, document, status, reply, output):
            result = 1
    return result


if __name__ == "__main__":
    sys.exit(main())
