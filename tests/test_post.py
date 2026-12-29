import contextlib
import http.client
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import tempfile
import threading
import unittest
from unittest import mock

from openwatch import post
from openwatch.bundle import Bundle
from openwatch.contract_list import ContractList
from openwatch.receipt import Signature

if __package__:
    from . import test_check_keys as fixtures
else:
    import test_check_keys as fixtures


TOKEN = f"test-{os.urandom(12).hex()}"  # Synthetic value for redaction tests.
LIST_REPLY = {"accepted": True, "block": 987654, "live": 2}
RECEIPT_REPLY = {
    "badge": True, "reason": "The signature and the chain match.",
    "entry_url": "/first", "badge_url": "/badge/first.svg", "receipt_id": "a" * 64,
    "heartbeat_token": TOKEN,
}


class Record(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.requests.append((self.path, self.headers["Content-Type"], data))
        status, reply = self.server.replies.pop(0)
        if status is None:
            return  # Drop the connection without returning a status.
        body = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
        self.send_response(status)
        if status in (302, 307):
            self.send_header("Location", "/redirected")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.requests.append(("GET", self.path))
        self.send_error(405)


def _connect_local_endpoint(server, connect=socket.create_connection):
    """Bind, activate, and verify a local loopback connection."""
    server.server_bind()
    server.server_activate()
    with connect(("127.0.0.1", server.server_port), timeout=1):
        server.socket.settimeout(1)
        try:
            peer, _ = server.socket.accept()
        finally:
            server.socket.settimeout(None)
        with peer:
            pass


def _start_test_transport(test_case, server, connect_pair, *, connect=socket.create_connection):
    """Use real local HTTP when reachable, otherwise the isolated socket pair."""
    try:
        _connect_local_endpoint(server, connect=connect)
    except OSError:
        # Some test runners prohibit listeners or loopback connections even
        # when bind succeeds. Close any bound socket and exercise the same HTTP
        # handler and client over a private pair of connected sockets.
        server.server_close()
        patch = mock.patch(
            "http.client.HTTPConnection.connect",
            autospec=True,
            side_effect=connect_pair,
        )
        patch.start()
        test_case.addCleanup(patch.stop)
        return "http://127.0.0.1:4870", "socketpair"
    url = f"http://127.0.0.1:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, args=(0.01,))
    thread.start()
    test_case.addCleanup(thread.join)
    test_case.addCleanup(server.shutdown)
    return url, "tcp"


class PostTests(unittest.TestCase):
    def setUp(self):
        self.sleep = mock.Mock()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        chain = fixtures.FakeChain()
        wallet = "0x" + "ab" * 20
        fixtures.add_eip1967_proxy(chain, wallet)
        signature = Signature("eip191", wallet, "0x" + "ab" * 65)
        self.first = replace(fixtures.check(chain), signature=signature)
        self.second = replace(self.first, subject=replace(self.first.subject, address="0x" + "cd" * 20))
        self.contracts = ContractList(
            1, "ethereum", 1, "Café", [fixtures.PROXY], [], self.first.read_at.utc, signature
        )
        self.listfile = self.write("list.json", self.contracts)
        self.one = self.write("one.json", self.first)
        self.two = self.write("two.json", self.second)

        self.server = HTTPServer(("127.0.0.1", 0), Record, bind_and_activate=False)
        self.addCleanup(self.server.server_close)
        self.server.requests = []
        self.server.replies = []
        self.url, self.transport = _start_test_transport(self, self.server, self.connect_pair)

    def connect_pair(self, connection):
        address = connection.host, connection.port
        self.assertEqual(address, ("127.0.0.1", 4870))
        self.assertIn(connection.timeout, (post.TIMEOUT, post.LIST_TIMEOUT, post.BUNDLE_TIMEOUT))
        client, peer = socket.socketpair()
        client.settimeout(connection.timeout)

        def handle():
            with peer:
                self.server.finish_request(peer, address)

        thread = threading.Thread(target=handle)
        thread.start()
        self.addCleanup(thread.join)
        connection.sock = client

    def write(self, name, document):
        path = self.root / name
        path.write_text(document.to_json(), encoding="utf-8")
        return str(path)

    def invoke(self, *args, url=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = post.main([*args, "--to", url or self.url], sleep=self.sleep)
        text = out.getvalue() + err.getvalue()
        self.assertNotIn(TOKEN, text)
        return code, text

    def test_list_and_two_receipts(self):
        practice = dict(RECEIPT_REPLY, badge=False, reason="Practice network.", entry_url="/second")
        del practice["heartbeat_token"]
        self.server.replies = [
            (201, LIST_REPLY), (201, RECEIPT_REPLY), (201, practice),
        ]
        with mock.patch.object(type(os.environ), "__getitem__", side_effect=AssertionError):
            self.assertEqual(self.invoke("list", self.listfile, url=self.url + "/"), (
                0, "list.json HTTP 201 List accepted at block 987654 with 2 live contracts.\n"
            ))
            code, text = self.invoke("receipt", self.one, self.two)
        self.assertEqual(code, 0)
        first, second = text.splitlines()
        self.assertIn("one.json HTTP 201 Recorded. badge yes The signature and the chain match. /first", first)
        self.assertEqual(second, "two.json HTTP 201 Recorded. badge no Practice network. /second")
        self.assertNotIn(RECEIPT_REPLY["badge_url"], text)
        self.assertNotIn(RECEIPT_REPLY["receipt_id"], text)
        self.sleep.assert_not_called()

        def request(kind, document):
            body = json.dumps({kind: document.to_dict()}, sort_keys=True, separators=(",", ":"))
            return f"/api/openwatch/{kind}s", "application/json", body.encode()

        self.assertEqual(self.server.requests, [
            request("list", self.contracts), request("receipt", self.first),
            request("receipt", self.second),
        ])

    def test_repost_only_prints_reason_and_saves_nothing(self):
        reply = dict(RECEIPT_REPLY, reason="This signature is already on record.")
        del reply["heartbeat_token"]
        self.server.replies = [(201, reply)]
        folder = self.root / "tokens"
        self.assertEqual(self.invoke("receipt", self.one, "--token-out", str(folder)), (
            0, "one.json HTTP 201 This signature is already on record.\n"
        ))
        self.assertFalse(folder.exists())
        self.sleep.assert_not_called()

    def test_list_never_uses_receipt_fields(self):
        target = self.root / "unused"
        args = ("list", self.listfile, "--token-out", str(target))
        self.server.replies = [(201, {**LIST_REPLY, **RECEIPT_REPLY}), (201, RECEIPT_REPLY)]
        self.assertEqual(self.invoke(*args), (
            0, "list.json HTTP 201 List accepted at block 987654 with 2 live contracts.\n"
        ))
        self.assertEqual(self.invoke(*args)[0], 1)
        self.assertFalse(target.exists())

    def test_validate_whole_batch_before_sending(self):
        invalid = self.root / "invalid.json"
        invalid.write_text(self.first.to_json().replace("eip191", "invalid"))
        for args in (("receipt", self.one, str(invalid)), ("list", self.one),
                     ("receipt", self.listfile), ("list", self.listfile, self.one),
                     ("receipt",), ("receipt", str(self.root / "missing.json"))):
            code, text = self.invoke(*args)
            self.assertEqual((code, len(text.splitlines())), (2, 1))
        self.assertEqual(self.server.requests, [])

    def test_unsigned_requires_explicit_permission(self):
        for kind, document in (("list", self.contracts), ("receipt", self.first)):
            path = self.write("unsigned.json", replace(document, signature=None))
            code, text = self.invoke(kind, path)
            self.assertEqual(code, 2)
            self.assertIn("--unsigned", text)
            self.assertIn("recorded but never earns a badge", text)
            self.assertEqual(self.server.requests, [])
            self.server.replies = [(201, LIST_REPLY if kind == "list" else {"badge": False})]
            self.assertEqual(self.invoke(kind, path, "--unsigned")[0], 0)
            self.assertIsNone(json.loads(self.server.requests.pop()[2])[kind]["signature"])

    def test_only_https_or_local_http(self):
        for url in ("http://remote.invalid", "http://localhost.example", "http://[::2]",
                    "http://127.0.0.1@remote.invalid", "https://name@host", "https://host:99999",
                    "https://host?query", "ftp://localhost"):
            code, text = self.invoke("list", self.listfile, url=url)
            self.assertEqual(code, 2)
            self.assertIn("HTTPS", text)
        for host in ("localhost", "127.0.0.1", "[::1]"):
            self.assertEqual(post._base("http://" + host).scheme, "http")
        self.assertEqual(self.server.requests, [])

    def test_https_timeout_and_no_environment(self):
        with mock.patch("http.client.HTTPSConnection", side_effect=OSError(TOKEN)) as connect, \
                mock.patch.object(type(os.environ), "__getitem__", side_effect=AssertionError):
            self.assertEqual(self.invoke("list", self.listfile, url="https://record.invalid")[0], 1)
        self.assertEqual(connect.call_args.kwargs["timeout"], 90)
        self.assertTrue(connect.call_args.kwargs["context"].check_hostname)

    def test_private_token_never_overwritten(self):
        folder = self.root / "tokens"
        target = folder / f"{self.first.subject.chain_id}_{self.first.subject.address}.token"
        args = ("receipt", self.one, "--token-out", str(folder))
        for number, expected in enumerate((0, 0, 1)):
            token = TOKEN + str(number)
            self.server.replies = [(201, {"heartbeat_token": token,
                                          "reason": "Saved " + token, "entry_url": "/" + token})]
            code, text = self.invoke(*args)
            self.assertEqual(code, expected)
            self.assertEqual(len(text.splitlines()), 1)
        self.assertIn("already exist", text)
        for number, path in enumerate((target, target.with_suffix(".token.new"))):
            self.assertEqual(path.read_text(), TOKEN + str(number))
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertFalse(target.with_suffix(".token.new.new").exists())

    def test_receipt_tokens_and_unsaved_notice(self):
        self.server.replies = [(201, {"heartbeat_token": TOKEN})] * 3
        folder = self.root / "tokens"
        self.assertEqual(self.invoke("receipt", self.one, self.two, "--token-out", str(folder))[0], 0)
        for receipt in (self.first, self.second):
            path = folder / f"{receipt.subject.chain_id}_{receipt.subject.address}.token"
            self.assertEqual(path.read_text(), TOKEN)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        code, text = self.invoke("receipt", self.one)
        self.assertEqual(code, 0)
        self.assertIn("issued but not saved", text)
        self.assertIn("fresh receipt", text)

    def test_status_messages_and_exit_codes(self):
        target = self.root / "unused"
        for status, message, error in (
            (400, "The record refused it.", "Check the fields."),
            (401, "The watcher token was wrong or missing.", "Send the right watch token."),
            (403, "The record could not confirm the signer controls these contracts.",
             "Everyone who controls a live address must sign."),
            (409, "The record refused it.", "A newer list has arrived."),
            (409, "The record refused it.", "This address is already on another team's record."),
        ):
            with self.subTest(status=status, error=error):
                reply = {"error": error, "reason": "Wrong field.", "heartbeat_token": TOKEN}
                self.server.replies = [(status, reply), (201, LIST_REPLY)]
                code, text = self.invoke("list", self.listfile, "--token-out", str(target))
                self.assertEqual((code, text), (1, f"list.json HTTP {status} {message} {error}\n"))
                self.assertEqual(len(self.server.replies), 1)
                self.sleep.assert_not_called()
                self.assertFalse(target.exists())

    def test_token_repeated_in_error_is_not_printed(self):
        self.server.replies = [(400, {"error": "Failed " + TOKEN, "heartbeat_token": TOKEN})]
        self.assertEqual(self.invoke("receipt", self.one), (1, "one.json HTTP 400 The record refused it.\n"))

    def test_temporary_refusals_stop_after_three_attempts(self):
        for status, message in (
            (429, "Too many sends."),
            (503, "The record could not read the chain or is busy, so nothing was recorded."),
        ):
            with self.subTest(status=status):
                self.sleep.reset_mock()
                self.server.requests.clear()
                self.server.replies = [(status, {"error": "Try later."})] * 3 + [(201, LIST_REPLY)]
                code, text = self.invoke("list", self.listfile)
                self.assertEqual((code, text), (1, f"list.json HTTP {status} {message} Try later.\n"))
                self.assertEqual(self.sleep.call_args_list, [mock.call(5), mock.call(20)])
                self.assertEqual(self.server.requests, [self.server.requests[0]] * 3)

    def test_retry_budget_is_per_file_and_only_final_reply_is_reported(self):
        busy = (503, {"error": "Busy."})
        limited = (429, {"error": "Wait."})
        self.server.replies = [limited, busy, (201, RECEIPT_REPLY), busy, (201, RECEIPT_REPLY)]
        code, text = self.invoke("receipt", self.one, self.two)
        self.assertEqual(code, 0)
        self.assertEqual(len(text.splitlines()), 2)
        self.assertIn("one.json HTTP 201", text)
        self.assertIn("two.json HTTP 201", text)
        self.assertEqual(self.sleep.call_args_list, [mock.call(5), mock.call(20), mock.call(5)])
        first, second = self.server.requests[0], self.server.requests[-1]
        self.assertNotEqual(first, second)
        self.assertEqual(self.server.requests, [first] * 3 + [second] * 2)

    def test_retry_stops_on_permanent_refusal_or_dropped_connection(self):
        for status in (403, 409, 422, 500, None):
            with self.subTest(status=status):
                self.sleep.reset_mock()
                self.server.replies = [
                    (503, {"error": "Busy."}), (status, {"error": "No."}), (201, LIST_REPLY)
                ]
                self.assertEqual(self.invoke("list", self.listfile)[0], 1)
                self.sleep.assert_called_once_with(5)
                self.assertEqual(len(self.server.replies), 1)

    def test_continue_after_refusal_but_stop_on_network_failure(self):
        self.server.replies = [(400, {}), (201, {})]
        code, text = self.invoke("receipt", self.one, self.two)
        self.assertEqual(code, 1)
        self.assertEqual(len(text.splitlines()), 2)
        self.assertIn("two.json HTTP 201", text)
        self.server.replies = [(None, {}), (201, {})]
        self.assertEqual(self.invoke("receipt", self.one, self.two)[0], 1)
        self.assertEqual(len(self.server.requests), 3)
        self.sleep.assert_not_called()

    def test_no_redirect_or_unknown_status_details(self):
        for status in (302, 307, 404, 408, 422, 500, 502, 504):
            self.server.replies = [(status, {"reason": TOKEN}), (201, {})]
            code, text = self.invoke("receipt", self.one)
            self.assertEqual((code, text.strip()), (1, f"one.json HTTP {status}"))
            self.assertEqual(len(self.server.replies), 1)
            self.sleep.assert_not_called()

    def test_response_size_limit(self):
        body = json.dumps({"reason": "Fits.", "heartbeat_token": TOKEN}).encode()
        body = body.ljust(64 * 1024)
        self.server.replies = [(201, body + b" "), (201, body)]
        folder = self.root / "saved"
        target = folder / f"{self.first.subject.chain_id}_{self.first.subject.address}.token"
        args = ("receipt", self.one, "--token-out", str(folder))
        code, text = self.invoke(*args)
        self.assertEqual(code, 1)
        self.assertIn("too large", text)
        self.assertFalse(target.exists())
        code, text = self.invoke(*args)
        self.assertEqual(code, 0)
        self.assertIn("Fits.", text)
        self.assertEqual(target.read_text(), TOKEN)

    def bundle_case(self):
        receipts = [replace(self.first, subject=replace(self.first.subject, address=address), signature=None)
                    for address in (fixtures.PROXY, fixtures.ADMIN_ADDRESS, fixtures.OWNER_ADDRESS)]
        contracts = replace(self.contracts, live=[r.subject.address for r in receipts])
        self.bundle = Bundle(1, "ethereum", 1, contracts.signing_digest(), receipts,
                             contracts.made_utc, contracts.signature)
        self.folder = self.root / "tokens"
        self.paths = [self.folder / f"1_{r.subject.address}.token" for r in receipts]
        self.args = ("bundle", self.write("bundle.json", self.bundle), "--token-out", str(self.folder))
        self.items = [dict(address=r.subject.address, receipt_id=r.receipt_id(), badge=True,
                           reason="Matches.", entry_url=f"/entry/{i}", badge_url=f"/badge/{i}")
                      for i, r in enumerate(receipts)]
        return {"block": 12345, "signer": self.first.signature.signer, "items": self.items}

    def test_bundle_partial_success_and_private_tokens(self):
        reply = self.bundle_case()
        self.items[0]["heartbeat_token"] = TOKEN + "0"
        self.items[1].update(badge=False, reason="Changed.\nRead again.")
        self.items[2].update(heartbeat_token=TOKEN + "2", reason=TOKEN + "0", entry_url="/" + TOKEN + "2")
        self.server.replies = [(201, reply)]
        code, text = self.invoke(*self.args)
        self.assertEqual(code, 1)
        self.assertEqual(text.splitlines(), [
            f"{fixtures.PROXY} badge yes Matches. /entry/0 Token saved to {self.paths[0]}.",
            f"{fixtures.ADMIN_ADDRESS} badge no Changed. Read again. /entry/1",
            f"{fixtures.OWNER_ADDRESS} badge yes Token saved to {self.paths[2]}.",
            "2 of 3 contracts badged.",
            "Sending 3 contracts. The record checks each one before it replies, so this can take a few minutes.",
        ])
        body = json.dumps({"bundle": self.bundle.to_dict()}, sort_keys=True, separators=(",", ":"))
        self.assertEqual(self.server.requests, [("/api/openwatch/bundles", "application/json", body.encode())])
        self.assertFalse(self.paths[1].exists())
        for i in (0, 2):
            self.assertEqual(self.paths[i].read_text(), TOKEN + str(i))
            self.assertEqual(stat.S_IMODE(self.paths[i].stat().st_mode), 0o600)

    def test_bundle_mismatch_still_saves_only_matching_tokens(self):
        reply = self.bundle_case()
        for i, item in enumerate(self.items):
            item["heartbeat_token"] = TOKEN + str(i)
        self.items.reverse()
        self.server.replies = [(201, reply)]
        code, text = self.invoke(*self.args)
        self.assertEqual(code, 1)
        self.assertIn("The record's reply does not match the bundle.", text)
        for i, path in enumerate(self.paths):
            self.assertEqual(path.read_text(), TOKEN + str(i))
        self.items[0]["receipt_id"] = self.items[1]["receipt_id"]
        self.items[1]["address"] = []
        self.server.replies = [(201, reply)]
        self.assertEqual(self.invoke(*self.args)[0], 1)
        self.assertEqual(list(self.folder.glob("*.new")), [self.paths[0].with_suffix(".token.new")])
        self.assertEqual(self.paths[0].with_suffix(".token.new").read_text(), TOKEN + "0")

    def test_bundle_repost_and_malformed_items(self):
        reply = self.bundle_case()
        for item in self.items:
            item["reason"] = post.REPOST_REASON
        self.server.replies = [(201, reply)]
        code, text = self.invoke(*self.args)
        self.assertEqual(code, 0)
        self.assertIn("3 of 3 contracts badged.", text)
        self.items[1]["badge"] = False
        self.server.replies = [(201, reply)]
        self.assertEqual(self.invoke(*self.args)[0], 1)
        self.assertEqual(list(self.folder.iterdir()), [])
        for items in (None, [], self.items[:2], self.items + [None], [self.items[0]] * 3):
            self.server.replies = [(201, dict(reply, items=items))]
            code, text = self.invoke(*self.args)
            self.assertEqual(code, 1)
            self.assertIn("does not match", text)

    def test_bundle_no_overwrite_and_retry(self):
        reply = self.bundle_case()
        self.server.replies = [(503, {"error": "Busy."})] * 3
        code, text = self.invoke(*self.args)
        self.assertEqual((code, len(text.splitlines())), (1, 2))
        self.assertIn("Nothing was recorded for any contract.", text)
        self.assertEqual(self.sleep.call_args_list, [mock.call(5), mock.call(20)])
        self.items[0]["heartbeat_token"] = TOKEN
        self.server.replies = [(201, reply)] * 3
        self.assertEqual(self.invoke(*self.args)[0], 0)
        self.assertEqual(self.invoke(*self.args)[0], 0)
        self.items[2]["heartbeat_token"] = TOKEN + "2"
        code, text = self.invoke(*self.args)
        self.assertEqual(code, 1)
        self.assertIn("Make and sign a fresh bundle to get a new one.", text)
        self.assertIn("1 watcher tokens were issued but not saved.", text)
        self.assertEqual(self.paths[2].read_text(), TOKEN + "2")

    def test_bundle_error_redaction(self):
        reply = self.bundle_case()
        self.items[0]["heartbeat_token"] = TOKEN
        self.server.replies = [(400, dict(reply, error="Check " + TOKEN))]
        self.assertEqual(self.invoke(*self.args)[0], 1)

    def test_bundle_counts_unmatched_tokens_without_printing_them(self):
        for location in ("receipt_id", "address", "top"):
            with self.subTest(location=location):
                reply = self.bundle_case()
                if location == "top":
                    reply["heartbeat_token"] = TOKEN
                    self.items[1].update(reason=TOKEN, entry_url="/" + TOKEN)
                else:
                    self.items[0][location] = "0x" + "ff" * 20 if location == "address" else "f" * 64
                    self.items[0]["heartbeat_token"] = TOKEN
                with mock.patch.object(post, "_post", return_value=(201, reply)):
                    code, text = self.invoke(*self.args)
                self.assertEqual(code, 1)
                self.assertEqual(text.splitlines().count(
                    "1 watcher tokens were issued but not saved. Make and sign a fresh bundle for those contracts."
                ), 1)
                self.assertEqual(list(self.folder.iterdir()), [])

    def test_bundle_counts_occurrences_even_when_tokens_repeat(self):
        reply = self.bundle_case()
        reply["heartbeat_token"] = TOKEN
        self.items[0]["heartbeat_token"] = TOKEN
        self.items[1].update(receipt_id="bad", heartbeat_token=TOKEN)
        self.items[2]["heartbeat_token"] = ""
        with mock.patch.object(post, "_post", return_value=(201, reply)):
            code, text = self.invoke(*self.args)
        self.assertEqual(code, 1)
        self.assertIn("2 watcher tokens were issued but not saved.", text)
        self.assertEqual(self.paths[0].read_text(), TOKEN)

    def test_bundle_requires_writable_token_folder_before_post(self):
        self.bundle_case()
        with mock.patch.object(post, "_post", return_value=(400, {})) as send:
            self.assertEqual(self.invoke(*self.args[:2]), (
                2, "Give --token-out with a private folder so the watcher tokens are saved.\n"))
            self.assertEqual(self.invoke(*self.args[:-1], str(Path(self.one) / "tokens"))[0], 2)
            with mock.patch("tempfile.NamedTemporaryFile", side_effect=PermissionError):
                self.assertEqual(self.invoke(*self.args)[0], 2)
            send.assert_not_called()

    def test_bundle_prepares_private_folder_before_post(self):
        reply = self.bundle_case()
        folder = self.folder / "private"

        def send(*args):
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
            self.assertEqual(list(folder.iterdir()), [])
            return 201, reply

        with mock.patch.object(post, "_post", side_effect=send):
            self.assertEqual(self.invoke(*self.args[:-1], str(folder))[0], 0)

    def test_bundle_429_is_final(self):
        self.bundle_case()
        with mock.patch.object(post, "_post", return_value=(429, {})) as send:
            self.assertEqual(self.invoke(*self.args)[0], 1)
            send.assert_called_once()
            self.sleep.assert_not_called()

    def test_bundle_badge_requires_true(self):
        reply = self.bundle_case()
        self.items[0]["badge"] = 1
        self.items[1]["badge"] = "yes"
        with mock.patch.object(post, "_post", return_value=(201, reply)):
            code, text = self.invoke(*self.args)
        self.assertEqual(code, 1)
        self.assertEqual(text.count("badge no"), 2)
        self.assertIn("1 of 3 contracts badged.", text)

    def test_bundle_waits_longer_than_a_receipt(self):
        self.bundle_case()
        with mock.patch.object(post, "_exchange", side_effect=TimeoutError(TOKEN)) as exchange:
            self.invoke(*self.args)
        self.assertEqual(exchange.call_args.args[3], post.BUNDLE_TIMEOUT)
        with mock.patch.object(post, "_exchange", side_effect=TimeoutError(TOKEN)) as exchange:
            self.invoke("receipt", self.one)
        self.assertEqual(exchange.call_args.args[3], post.TIMEOUT)
        with mock.patch.object(post, "_exchange", side_effect=TimeoutError(TOKEN)) as exchange:
            self.invoke("list", self.listfile)
        self.assertEqual(exchange.call_args.args[3], post.LIST_TIMEOUT)
        self.assertEqual((post.TIMEOUT, post.LIST_TIMEOUT, post.BUNDLE_TIMEOUT), (30, 90, 300))

    def test_lost_reply_says_what_failed_and_that_it_may_be_recorded(self):
        self.bundle_case()

        def sent_then_timeout(url, route, body, timeout, state):
            state["sent"] = True
            raise TimeoutError(TOKEN)

        with mock.patch.object(post, "_exchange", side_effect=sent_then_timeout):
            code, text = self.invoke(*self.args)
        self.assertEqual(code, 1)
        self.assertIn("got no reply from the record: the connection timed out after 0 seconds.", text)
        self.assertIn("The record may have recorded it. Check its entry pages before you send it again.", text)
        self.assertIn("Sending the same signature again returns no new watcher tokens.", text)
        self.assertEqual(self.sleep.call_args_list, [])

    def test_failure_before_sending_says_nothing_was_sent(self):
        self.bundle_case()
        cases = [(ConnectionRefusedError(TOKEN), "the connection was refused or dropped"),
                 (ssl.SSLError(TOKEN), "the secure connection failed"),
                 (TimeoutError(TOKEN), "the connection timed out"),
                 (http.client.IncompleteRead(TOKEN.encode()), "the reply was cut off or malformed")]
        for error, words in cases:
            with self.subTest(words), mock.patch.object(post, "_exchange", side_effect=error):
                code, text = self.invoke(*self.args)
            self.assertEqual(code, 1)
            self.assertIn(f": {words} after 0 seconds. Nothing was sent.", text)
            self.assertNotIn("may have recorded", text)

    def test_bundle_post_body_limit(self):
        reply = self.bundle_case()
        signed = replace(self.bundle, signature=Signature("eip1271", self.first.signature.signer,
                                                          "0x" + "cd" * 2048))
        base = json.dumps({"bundle": signed.to_dict()}, sort_keys=True, separators=(",", ":"))
        first, *rest = signed.receipts
        for size, expected in ((32768, 0), (32769, 2)):
            sentence = first.answer.sentence + "!" * (size - len(base.encode()))
            padded = replace(first, answer=replace(first.answer, sentence=sentence))
            self.write("bundle.json", replace(signed, receipts=[padded, *rest]))
            with mock.patch.object(post, "_post", return_value=(201, reply)) as send:
                self.assertEqual(self.invoke(*self.args)[0], expected)
                if expected == 0:
                    self.assertEqual(len(send.call_args.args[2]), size)
                else:
                    send.assert_not_called()

    def test_bundle_local_refusals(self):
        self.bundle_case()
        unsigned = self.write("unsigned.json", replace(self.bundle, signature=None))
        self.assertEqual(self.invoke("bundle", unsigned, *self.args[2:]), (
            2, "Sign the bundle first. An unsigned bundle is never accepted.\n"))
        for args in (("bundle", *self.args[2:]), (*self.args, self.args[1])):
            self.assertEqual(self.invoke(*args), (2, "Give exactly one bundle.\n"))
        for args in ((*self.args, "--unsigned"),
                     ("bundle", self.args[1], "--token-out", self.one)):
            self.assertEqual(self.invoke(*args)[0], 2)
        large = Signature("eip1271", self.first.signature.signer, "0x" + "cd" * 16384)
        path = self.write("large.json", replace(self.bundle, signature=large))
        self.assertEqual(self.invoke("bundle", path, *self.args[2:])[0], 2)
        self.assertFalse(self.server.requests)


class _FakeLocalServer:
    def __init__(self, *, bind_error=None):
        self.bind_error = bind_error
        self.server_port = 0
        self.bind_calls = 0
        self.activate_calls = 0
        self.close_calls = 0
        self.started = threading.Event()
        self._stop = threading.Event()
        self.peer = mock.MagicMock()
        self.socket = mock.MagicMock()
        self.socket.accept.return_value = (self.peer, ("127.0.0.1", 55555))

    def server_bind(self):
        self.bind_calls += 1
        if self.bind_error is not None:
            raise self.bind_error
        self.server_port = 54321

    def server_activate(self):
        self.activate_calls += 1

    def server_close(self):
        self.close_calls += 1

    def serve_forever(self, poll_interval=0.5):
        self.started.set()
        self._stop.wait(timeout=5)

    def shutdown(self):
        self._stop.set()


class PostTransportTests(unittest.TestCase):
    def test_normal_operation_uses_real_local_http_server(self):
        original_connect = http.client.HTTPConnection.connect
        server = _FakeLocalServer()
        probed = []

        def fake_connect(address, timeout=None):
            probed.append((address, timeout))
            return contextlib.nullcontext()

        url, transport = _start_test_transport(
            self,
            server,
            mock.Mock(side_effect=AssertionError("socket pair should not be used")),
            connect=fake_connect,
        )
        self.assertEqual((url, transport), ("http://127.0.0.1:54321", "tcp"))
        self.assertEqual(probed, [(("127.0.0.1", 54321), 1)])
        self.assertEqual((server.bind_calls, server.activate_calls, server.close_calls), (1, 1, 0))
        self.assertTrue(server.started.wait(timeout=1))
        self.assertIs(http.client.HTTPConnection.connect, original_connect)
        server.peer.__exit__.assert_called_once()

    def test_bind_permission_error_selects_socket_pair(self):
        original_connect = http.client.HTTPConnection.connect
        server = _FakeLocalServer(bind_error=PermissionError(1, "Operation not permitted"))
        url, transport = _start_test_transport(
            self,
            server,
            mock.Mock(),
            connect=mock.Mock(side_effect=AssertionError("connect should not run after bind error")),
        )
        self.assertEqual((url, transport), ("http://127.0.0.1:4870", "socketpair"))
        self.assertEqual((server.bind_calls, server.activate_calls, server.close_calls), (1, 0, 1))
        self.assertFalse(server.started.is_set())
        self.assertIsNot(http.client.HTTPConnection.connect, original_connect)

    def test_connect_permission_error_after_bind_selects_socket_pair_and_delivers_http(self):
        original_connect = http.client.HTTPConnection.connect
        fake_server = _FakeLocalServer()
        url, transport = _start_test_transport(
            self,
            fake_server,
            mock.Mock(),
            connect=mock.Mock(side_effect=PermissionError(1, "Operation not permitted")),
        )
        self.assertEqual((url, transport), ("http://127.0.0.1:4870", "socketpair"))
        self.assertEqual((fake_server.bind_calls, fake_server.activate_calls, fake_server.close_calls), (1, 1, 1))
        self.assertFalse(fake_server.started.is_set())
        self.assertIsNot(http.client.HTTPConnection.connect, original_connect)

        # Also exercise the full HTTP client and Record handler over socketpair
        # when binding succeeds or fails but local TCP connect is denied.
        self.doCleanups()
        server = HTTPServer(("127.0.0.1", 0), Record, bind_and_activate=False)
        self.addCleanup(server.server_close)
        server.requests = []
        server.replies = [(201, LIST_REPLY)]

        def connect_pair(connection):
            address = connection.host, connection.port
            self.assertEqual(address, ("127.0.0.1", 4870))
            self.assertEqual(connection.timeout, post.LIST_TIMEOUT)
            client, peer = socket.socketpair()
            client.settimeout(connection.timeout)

            def handle():
                with peer:
                    server.finish_request(peer, address)

            thread = threading.Thread(target=handle)
            thread.start()
            self.addCleanup(thread.join)
            connection.sock = client

        url, transport = _start_test_transport(
            self,
            server,
            connect_pair,
            connect=mock.Mock(side_effect=PermissionError(1, "Operation not permitted")),
        )
        self.assertEqual((url, transport), ("http://127.0.0.1:4870", "socketpair"))
        with tempfile.TemporaryDirectory() as folder:
            chain = fixtures.FakeChain()
            wallet = "0x" + "ab" * 20
            fixtures.add_eip1967_proxy(chain, wallet)
            signature = Signature("eip191", wallet, "0x" + "ab" * 65)
            receipt = replace(fixtures.check(chain), signature=signature)
            contracts = ContractList(
                1, "ethereum", 1, "Café", [fixtures.PROXY], [], receipt.read_at.utc, signature
            )
            listfile = Path(folder) / "list.json"
            listfile.write_text(contracts.to_json(), encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = post.main(["list", str(listfile), "--to", url], sleep=mock.Mock())
            self.assertEqual(
                (code, out.getvalue() + err.getvalue()),
                (0, "list.json HTTP 201 List accepted at block 987654 with 2 live contracts.\n"),
            )
            expected_body = json.dumps(
                {"list": contracts.to_dict()}, sort_keys=True, separators=(",", ":")
            ).encode()
            self.assertEqual(server.requests, [("/api/openwatch/lists", "application/json", expected_body)])
