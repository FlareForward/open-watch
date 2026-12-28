import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from openwatch import __version__, watch

if __package__:
    from . import test_check_keys as fixtures
else:
    import test_check_keys as fixtures


HOOK = "https://reports.invalid/watch?project=one"
TOKEN = "fake-test-value"


class WatchTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "receipt.json"
        self.chain = fixtures.FakeChain()
        fixtures.add_eip1967_proxy(self.chain, fixtures.ADMIN_ADDRESS)
        self.saved = fixtures.check(self.chain)
        self.path.write_text(self.saved.to_json(), encoding="utf-8")
        self.chain.block += 1
        self.chain.payloads.clear()
        self.rpc = self.patch("openwatch.watch.Rpc", return_value=fixtures.rpc_for(self.chain))
        self.patch("openwatch.check_keys._default_explorer_transport", side_effect=AssertionError)
        self.https = self.patch("openwatch.watch.http.client.HTTPSConnection")
        self.http = self.patch("openwatch.watch.http.client.HTTPConnection")
        for connection in (self.https, self.http):
            connection.return_value.getresponse.return_value.__enter__.return_value.status = 204

    def patch(self, name, **kwargs):
        patcher = mock.patch(name, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def invoke(self, *args, address=fixtures.PROXY, chain="ethereum", once=True):
        argv = ["--chain", chain, address, "--receipt", str(self.path), *args]
        if once:
            argv.append("--once")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = watch.main(argv)
        self.assertNotIn(TOKEN, out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def test_unchanged_across_blocks(self):
        code, out, err = self.invoke("--rpc", "https://rpc.invalid")
        self.assertEqual((code, err), (0, ""))
        self.assertRegex(out, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ block 12346 unchanged\n$")
        self.rpc.assert_called_once_with("https://rpc.invalid")
        reads = [p for p in self.chain.payloads if p["method"] == "eth_getCode"]
        self.assertTrue(reads)
        self.assertTrue(all(p["params"][-1] == hex(self.chain.block) for p in reads))

    def test_changed_controller_and_webhook(self):
        fixtures.add_eip1967_proxy(self.chain, fixtures.OWNER_ADDRESS)
        live = fixtures.check(self.chain)
        with mock.patch.dict(os.environ, {"OPENWATCH_HEARTBEAT_TOKEN": TOKEN}):
            code, out, err = self.invoke("--webhook", HOOK)
        self.assertEqual((code, err), (1, ""))
        self.assertIn(f"CHANGED: controller {fixtures.ADMIN_ADDRESS} -> {fixtures.OWNER_ADDRESS}", out)
        self.https.assert_called_once_with("reports.invalid", None, timeout=10)
        request = self.https.return_value.request
        request.assert_called_once()
        self.assertEqual(request.call_args.args, ("POST", "/watch?project=one"))
        headers = request.call_args.kwargs["headers"]
        self.assertEqual(headers["X-OpenWatch-Token"], TOKEN)
        self.assertEqual(headers["User-Agent"], f"openwatch/{__version__}")
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertEqual(json.loads(request.call_args.kwargs["body"]), {
            "chain_id": 1, "address": fixtures.PROXY, "receipt_id": self.saved.receipt_id(),
            "read_at": {"utc": out.split()[0], "block": self.chain.block},
            "control": {"controller": fixtures.OWNER_ADDRESS},
            "code": {"implementation_code_sha256": live.code.implementation_code_sha256,
                     "proxy_code_sha256": live.code.proxy_code_sha256},
        })

    def test_code_kind_signers_and_delay(self):
        admin = fixtures.ADMIN_ADDRESS
        self.chain.code[fixtures.PROXY] = "0x6003"
        self.chain.code[fixtures.IMPLEMENTATION_ADDRESS] = "0x6004"
        fixtures.add_safe(
            self, self.chain, admin, owners=(fixtures.OWNER_ADDRESS, fixtures.SECOND_OWNER)
        )
        code, out, _ = self.invoke()
        self.assertEqual(code, 1)
        for change in ("implementation code", "proxy code", "control kind one_key -> multisig",
                       "signers none -> 2 of 2"):
            self.assertIn(change, out)
        self.chain.calls.clear()
        self.chain.calls[(admin, fixtures.GET_MIN_DELAY)] = fixtures.encode_uint(3600)
        self.assertIn("delay (seconds) None -> 3600", self.invoke()[1])

    def test_unreadable_sends_no_heartbeat(self):
        self.rpc.return_value.transport = mock.Mock(side_effect=TimeoutError)
        code, out, err = self.invoke("--webhook", HOOK)
        self.assertEqual(code, 3)
        self.assertEqual(err, "No heartbeat sent: the chain could not be read.\n")
        self.assertIn("block 0 could not read the chain", out)
        self.assertNotIn("unchanged", out)
        self.https.return_value.request.assert_not_called()

    def test_heartbeat_has_exactly_the_record_door_fields(self):
        # The public record refuses any other key set.
        with mock.patch.dict(os.environ, {"OPENWATCH_HEARTBEAT_TOKEN": TOKEN}):
            self.assertEqual(self.invoke("--webhook", HOOK)[0], 0)
        body = json.loads(self.https.return_value.request.call_args.kwargs["body"])
        self.assertEqual(set(body), {"chain_id", "address", "receipt_id", "read_at", "control", "code"})
        self.assertEqual(set(body["read_at"]), {"utc", "block"})
        self.assertEqual(set(body["control"]), {"controller"})
        self.assertEqual(set(body["code"]), {"implementation_code_sha256", "proxy_code_sha256"})
        self.assertEqual(body["receipt_id"], self.saved.receipt_id())
        self.assertEqual(body["read_at"]["block"], self.chain.block)

    def test_wrong_rpc_network_or_missing_contract_is_unreadable(self):
        self.chain.chain_id = 14
        self.assertEqual(self.invoke()[0], 3)
        self.chain.chain_id = 1
        self.chain.code.clear()
        self.assertEqual(self.invoke()[0], 3)

    def test_wrong_address_chain_or_interval_fails_before_rpc(self):
        for code, out, err in (self.invoke(address=fixtures.OWNER_ADDRESS),
                               self.invoke(chain="base"), self.invoke("--every", "59")):
            self.assertEqual((code, out, len(err.splitlines())), (2, "", 1))
        self.rpc.assert_not_called()

    def test_http_restricted_to_local_hosts(self):
        for host in ("remote.invalid", "localhost.example", "127.0.0.1@remote.invalid", "localhost:99999"):
            self.assertEqual(self.invoke("--webhook", "http://" + host)[0], 2)
        self.rpc.assert_not_called()
        with mock.patch.dict(os.environ, {}, clear=True):
            for host in ("localhost", "127.0.0.1"):
                self.assertEqual(self.invoke("--webhook", f"http://{host}:8080")[0], 0)
                self.http.assert_called_with(host, 8080, timeout=10)
                request = self.http.return_value.request.call_args.kwargs
                self.assertNotIn("X-OpenWatch-Token", request["headers"])
                self.assertEqual(json.loads(request["body"])["receipt_id"], self.saved.receipt_id())

    def test_failed_webhook_does_not_stop_loop_or_print_token(self):
        sleep = self.patch("openwatch.watch.time.sleep", side_effect=[None, KeyboardInterrupt])
        request = self.https.return_value.request
        request.side_effect = [OSError(TOKEN), None]
        with mock.patch.dict(os.environ, {"OPENWATCH_HEARTBEAT_TOKEN": TOKEN}):
            code, out, err = self.invoke("--webhook", HOOK, once=False)
        self.assertEqual(code, 0)
        self.assertEqual(out.count("unchanged"), 2)
        self.assertEqual(err.splitlines(), ["Could not send the webhook."])
        self.assertEqual(request.call_count, 2)
        self.assertEqual(sleep.call_args_list, [mock.call(3600), mock.call(3600)])

    def test_redirect_is_a_failure_and_does_not_change_exit_code(self):
        self.https.return_value.getresponse.return_value.__enter__.return_value.status = 302
        code, out, err = self.invoke("--webhook", HOOK)
        self.assertEqual(code, 0)
        self.assertIn("unchanged", out)
        self.assertIn("webhook", err)
        self.https.return_value.request.assert_called_once()
