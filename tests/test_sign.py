import contextlib
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from openwatch import sign
from openwatch.bundle import Bundle
from openwatch.chains import CHAINS
from openwatch.contract_list import ContractList
from openwatch.keccak import keccak256
from openwatch.rpc import Rpc, RpcError
from openwatch.receipt import Receipt, Signature

if __package__:
    from . import test_check_keys as fixtures
else:
    import test_check_keys as fixtures


WALLET = "0x" + "ab" * 20
VALUE = "0x" + "AB" * 65
OWNER_A = "0x" + "01" * 20
OWNER_B = "0x" + "bc" * 20
SIG_A = "ab" * 64 + "1b"
SIG_B = "cd" * 64 + "1c"
PAIRS = (OWNER_B + ":0x" + SIG_B.upper(), OWNER_A + ":" + SIG_A)
MAGIC = "0x1626ba7e"
INVALID = "0xffffffff"
# Foundry cast hash-message on the fixed Flare list's signing text.
LIST_HASH = "0xf9ac7073395a3735f3affa7195672361f076663aa2f3af0a865f3f8280ce167a"
PRACTICE = ("--practice", "--chain-id", "14", "--date", "2026-12-21")
PRACTICE_TEXT = "Open Watch practice signature 2026-12-21"
PRACTICE_NOTICE = "A practice signature is never posted and never earns a badge."


def message_digest(text):
    body = text.encode()
    return keccak256(b"\x19Ethereum Signed Message:\n%d%s" % (len(body), body))


class SigningTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "report.json"
        self.output = self.path.with_name("report.signed.json")
        chain = fixtures.FakeChain()
        fixtures.add_eip1967_proxy(chain, WALLET)
        self.receipt = fixtures.check(chain)
        self.path.write_text(self.receipt.to_json(), encoding="utf-8")
        self.contracts = ContractList(
            1, "ethereum", 1, "Team", [fixtures.PROXY], [], self.receipt.read_at.utc, None
        )

        self.bundle = Bundle(1, "ethereum", 1, self.contracts.signing_digest(),
                             [self.receipt], self.receipt.read_at.utc, None)
        self.flare = ContractList(
            1, "flare", 14, "Team", ["0x" + "11" * 20], [], "2026-01-01T00:00:00Z", None
        )
        self.typed = self.path.with_name("message.json")
        self.combine = ("--safe", WALLET, "--combine", *PAIRS)

    def invoke(self, *args):
        return self.run_cli(str(self.path), *args)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = sign.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_digest_and_message_cover_unsigned_document(self):
        for doc, prefix in (
            (self.receipt, "Open Watch receipt v1 "),
            (self.contracts, "Open Watch contract list v1 "),
            (self.bundle, "Open Watch bundle v1 "),
        ):
            data = json.dumps(doc.to_dict(), sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256(data.encode("utf-8")).hexdigest()
            for scheme, value in (("eip191", VALUE), ("eip1271", VALUE), ("eip1271", VALUE + "ab")):
                with self.subTest(prefix=prefix, scheme=scheme, size=len(value)):
                    signed = replace(doc, signature=Signature(scheme, WALLET, value))
                    restored = type(doc).from_dict(json.loads(signed.to_json()))
                    for item in (doc, restored):
                        self.assertEqual(item.signing_digest(), digest)
                        self.assertEqual(item.signing_message(), prefix + digest)

    def test_kind_block_time_and_answer_change_only_the_signing_digest(self):
        receipt = self.receipt
        for changed in (
            replace(receipt, kind="pre-change"),
            replace(receipt, read_at=replace(receipt.read_at, block=42)),
            replace(receipt, read_at=replace(receipt.read_at, utc="2026-01-01T00:00:00Z")),
            replace(receipt, answer=replace(receipt.answer, sentence="Yes. One key.")),
        ):
            self.assertNotEqual(receipt.signing_digest(), changed.signing_digest())
            self.assertEqual(receipt.receipt_id(), changed.receipt_id())

    def test_bad_signatures_are_rejected_before_hashing(self):
        for doc in (self.receipt, self.contracts):
            for scheme, value in (
                ("eip191", VALUE[:-2]), ("eip191", VALUE + "ff"),
                ("eip191", VALUE[:-1] + "g"), ("eip1271", VALUE[:-2]),
                ("eip1271", VALUE + "0"), ("eip1271", VALUE + "zz"),
                ("eip1271", VALUE[2:]), ("other", VALUE),
            ):
                with self.subTest(scheme=scheme, size=len(value)), self.assertRaises(ValueError):
                    replace(doc, signature=Signature(scheme, WALLET, value)).signing_digest()

    def test_preview_writes_nothing(self):
        for document in (self.receipt, self.contracts, self.bundle):
            self.path.write_text(document.to_json(), encoding="utf-8")
            code, out, err = self.invoke()
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(out.splitlines()[0], document.signing_message())
            for text in ("cast wallet sign --ledger", "Safe", "--signer", "--signature", "--scheme eip1271"):
                self.assertIn(text, out)
            self.assertEqual(list(self.path.parent.iterdir()), [self.path])
            self.assertEqual(self.path.read_text(encoding="utf-8"), document.to_json())

    def test_sign_and_only_overwrite_with_force(self):
        args = ("--signer", "0x" + "AB" * 20, "--signature", VALUE)
        code, out, err = self.invoke(*args)
        self.assertEqual((code, err), (0, ""))
        self.assertIn(str(self.output), out)
        self.assertIn("Signed file written.", out)
        signed = Receipt.from_dict(json.loads(self.output.read_text()))
        self.assertEqual(signed.signature, Signature("eip191", WALLET, VALUE.lower()))
        self.assertEqual(signed.receipt_id(), self.receipt.receipt_id())
        self.output.write_text("keep")
        self.assertEqual(self.invoke(*args)[0], 2)
        self.assertEqual(self.output.read_text(), "keep")
        self.assertEqual(self.invoke(*args, "--force")[0], 0)
        self.assertEqual(json.loads(self.output.read_text()), signed.to_dict())

    def test_signing_does_not_consult_environment_or_network(self):
        with mock.patch.object(type(os.environ), "__getitem__", side_effect=AssertionError), \
                mock.patch("socket.socket", side_effect=AssertionError):
            self.assertEqual(self.invoke()[0], 0)
            self.assertEqual(self.invoke("--signer", WALLET, "--signature", VALUE)[0], 0)

    def test_non_controller_warns_and_still_writes(self):
        code, _, err = self.invoke("--signer", fixtures.SAFE_ADDRESS, "--signature", VALUE)
        self.assertEqual(code, 0)
        self.assertTrue(self.output.exists())
        self.assertIn("will not count it as signed by the controller", err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_multisig_list_custom_output(self):
        self.path.write_text(self.contracts.to_json())
        out = self.path.with_name("approved.json")
        code, _, err = self.invoke("--scheme", "eip1271", "--signer", fixtures.SAFE_ADDRESS,
                                   "--signature", VALUE + "CC", "--out", str(out))
        self.assertEqual((code, err), (0, ""))
        signed = ContractList.from_dict(json.loads(out.read_text()))
        self.assertEqual(signed.signature, Signature("eip1271", fixtures.SAFE_ADDRESS, VALUE.lower() + "cc"))
        self.assertEqual(signed.signing_message(), self.contracts.signing_message())

    def test_invalid_options_give_one_line_and_no_file(self):
        for args in (
            ("--signer", WALLET), ("--signature", VALUE), ("--force",),
            ("--signer", "0x1", "--signature", VALUE),
            ("--signer", WALLET, "--signature", VALUE + "00"),
            ("--signer", WALLET, "--signature", VALUE + "0", "--scheme", "eip1271"),
            ("--signer", WALLET, "--signature", VALUE, "--scheme", "other"),
        ):
            code, out, err = self.invoke(*args)
            self.assertEqual((code, out, len(err.splitlines())), (2, "", 1))
            self.assertFalse(self.output.exists())

    def test_repeated_json_keys_refused(self):
        self.path.write_text('{"kind":"pre-change",' + self.receipt.to_json()[1:])
        self.assertEqual(self.invoke()[0], 2)

    def test_typed_data_and_device_hash(self):
        for doc, number in ((self.flare, 14), (self.receipt, 1), (self.bundle, 1)):
            self.path.write_text(doc.to_json())
            with mock.patch.object(type(os.environ), "__getitem__", side_effect=AssertionError), \
                    mock.patch("socket.socket", side_effect=AssertionError):
                code, out, err = self.invoke("--safe", "0x" + "AB" * 20,
                                             "--typed-data", str(self.typed))
            self.assertEqual((code, err), (0, ""))
            digest = message_digest(doc.signing_message())
            expected_hash = self.check_typed_data(out, number, digest)
            if doc == self.flare:
                self.assertEqual("0x" + digest.hex(), LIST_HASH)
                # Independently computed with cast abi-encode and cast keccak.
                self.assertEqual(expected_hash, "0x9486faff9ad7c145f480135644cc618003faa0806aead43ba22a62a9137b84f8")
            self.assertEqual(self.path.read_text(), doc.to_json())
            self.typed.unlink()

    def check_device_message(self, out, number, digest):
        self.assertIn(
            f"Your device will ask you to sign a Safe message on chain {number} "
            f"for the Safe {WALLET}, with message {digest}. "
            "This is a message, not a transaction: no gas, and nothing moves.",
            out.splitlines(),
        )

    def check_typed_data(self, out, number, digest):
        expected = {
            "types": {
                "EIP712Domain": [
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"},
                ],
                "SafeMessage": [{"name": "message", "type": "bytes"}],
            },
            "domain": {"chainId": number, "verifyingContract": WALLET},
            "primaryType": "SafeMessage",
            "message": {"message": "0x" + digest.hex()},
        }
        self.assertEqual(json.loads(self.typed.read_text()), expected)
        domain_type = "0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218"
        msg_type = "0x60b3cbf8b4a223d68d641b3b6ddf9a298e7f33710cf3d3a9d1146b5a6150fbca"
        domain = keccak256(bytes.fromhex(domain_type[2:] + f"{number:064x}" + WALLET[2:].zfill(64)))
        body = keccak256(bytes.fromhex(msg_type[2:]) + keccak256(digest))
        expected_hash = "0x" + keccak256(b"\x19\x01" + domain + body).hex()
        self.assertIn("Safe message hash: " + expected_hash, out)
        self.check_device_message(out, number, "0x" + digest.hex())
        steps = [
            "cast wallet address --ledger --mnemonic-derivation-path \"PATH\"",
            "Always give the path.",
            "m/44'/60'/0'/0/N",
            "Account 5 is m/44'/60'/0'/0/4.",
            "Ledger Live: PATH is m/44'/60'/N'/0/0.",
            "It must print your owner address. If it does not, stop",
            f"cast wallet sign --ledger --mnemonic-derivation-path \"PATH\" --data --from-file {self.typed}",
            "APDU error 6700",
            "trezorctl ethereum get-address -n \"m/44h/60h/0h/0/N\"",
            f"trezorctl ethereum sign-typed-data -n \"m/44h/60h/0h/0/N\" {self.typed}",
            "Rabby", "not yet tested on Flare",
            f"cast wallet sign --browser --data --from-file {self.typed}",
            "Send back only the signature it prints.",
        ]
        positions = [out.index(step) for step in steps]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("\u2014", out)
        return expected_hash

    def test_practice_typed_data_and_device_hash(self):
        with mock.patch("openwatch.sign._load", side_effect=AssertionError), \
                mock.patch("socket.socket", side_effect=AssertionError):
            code, out, err = self.run_cli(*PRACTICE, "--safe", WALLET, "--typed-data", str(self.typed))
        self.assertEqual((code, err), (0, ""))
        self.assertIn(PRACTICE_TEXT, out.splitlines())
        self.assertIn(PRACTICE_NOTICE, out)
        self.check_typed_data(out, 14, message_digest(PRACTICE_TEXT))

    def test_practice_defaults_to_utc_and_uses_requested_chain(self):
        with mock.patch("openwatch.sign.datetime") as clock:
            clock.now.return_value = datetime(2028, 2, 29, 0, 1, tzinfo=timezone.utc)
            code, out, err = self.run_cli("--practice", "--chain-id", "19", "--safe", WALLET,
                                          "--typed-data", str(self.typed))
        self.assertEqual((code, err), (0, ""))
        clock.now.assert_called_once_with(timezone.utc)
        self.check_typed_data(out, 19, message_digest("Open Watch practice signature 2028-02-29"))

    def test_practice_options_cannot_mix_with_file_signing(self):
        prepare = ("--safe", WALLET, "--typed-data", str(self.typed))
        with mock.patch("openwatch.sign.Rpc", side_effect=AssertionError):
            for args in (
                ("--practice", *prepare),
                (*PRACTICE, "--typed-data", str(self.typed)),
                (*PRACTICE, *self.combine, "--out", str(self.path)),
                (*PRACTICE, *self.combine, "--force"),
                (*PRACTICE, *prepare, "--signature", VALUE, "--signer", WALLET),
                (str(self.path), "--practice", *prepare),
                (str(self.path), "--chain-id", "14", *prepare),
                (str(self.path), "--date", "2026-12-21", *prepare),
                *(("--practice", "--chain-id", n, *prepare) for n in ("0", "-1", "abc", str(1 << 256))),
                *(("--practice", "--chain-id", "14", "--date", day, *prepare)
                  for day in ("2026-02-29", "2026-1-1", "20261221")),
            ):
                with self.subTest(args=args):
                    self.assertEqual(self.run_cli(*args)[0], 2)
        self.assertFalse(self.typed.exists())
        self.assertEqual(self.path.read_text(), self.receipt.to_json())

    def test_safe_options_cannot_mix_or_overwrite_input(self):
        with mock.patch("openwatch.sign.Rpc", side_effect=AssertionError):
            for args in (
                ("--combine", *PAIRS),
                ("--typed-data", str(self.typed)),
                ("--safe", WALLET),
                ("--safe", WALLET, "--typed-data", str(self.path), "--force"),
                (*self.combine, "--typed-data", str(self.typed)),
                (*self.combine, "--scheme", "eip1271"),
                (*self.combine, "--signer", WALLET, "--signature", VALUE),
                (*self.combine, "--rpc", "file:///tmp"),
                ("--safe", WALLET[:-1], "--combine", *PAIRS),
            ):
                self.assertEqual(self.invoke(*args)[0], 2)
        self.assertEqual(self.path.read_text(), self.receipt.to_json())
        self.assertFalse(self.typed.exists())
        self.assertFalse(self.output.exists())

    def test_invalid_pairs_fail_before_rpc(self):
        with mock.patch("openwatch.sign.Rpc", side_effect=AssertionError):
            for bad in (
                "0x" + "BC" * 20 + ":" + SIG_A, OWNER_A + ":" + SIG_B,
                OWNER_A + ":" + SIG_A[2:], OWNER_A + ":" + SIG_A + "00",
                OWNER_A + ":" + SIG_A[:-2] + "00", OWNER_A + ":" + SIG_A[:-2] + "1d",
                OWNER_A + ":gg" + SIG_A[2:], OWNER_A[:-1] + ":" + SIG_A, SIG_A,
            ):
                with self.subTest(pair=bad):
                    code, out, err = self.invoke("--safe", WALLET, "--combine", PAIRS[0], bad)
                    self.assertEqual((code, out, len(err.splitlines())), (2, "", 1))
        self.assertFalse(self.output.exists())

    def fake_rpc(self, *answers, number=14):
        replies = iter(answers)
        calls = []

        def transport(request):
            if request["method"] == "eth_chainId":
                return {"result": hex(number)}
            self.assertEqual(request["method"], "eth_call")
            calls.append(request["params"])
            answer = next(replies)
            if isinstance(answer, Exception):
                raise answer
            return {"result": answer}

        return Rpc("https://rpc.test", transport=transport), calls

    def test_combine_exact_calldata_default_rpc_and_sorted_attachment(self):
        self.path.write_text(self.flare.to_json())
        rpc, calls = self.fake_rpc(RpcError("execution reverted: GS026"), MAGIC + "00" * 28)
        with mock.patch("openwatch.sign.Rpc", return_value=rpc) as client:
            code, out, err = self.invoke(*self.combine)
        self.assertEqual((code, err), (0, ""))
        client.assert_called_once_with(CHAINS["flare"]["rpc"])
        self.check_device_message(out, 14, LIST_HASH)
        self.check_sorted_calls(calls, LIST_HASH)
        signed = ContractList.from_dict(json.loads(self.output.read_text()))
        self.assertEqual(signed, replace(self.flare, signature=Signature("eip1271", WALLET, "0x" + SIG_A + SIG_B)))
        self.assertIn("accepted", out)

    def test_bundle_wallet_must_control_contracts(self):
        self.path.write_text(self.bundle.to_json())
        code, _, err = self.invoke("--signer", OWNER_A, "--signature", VALUE)
        self.assertEqual((code, err), (2, "The signer must be the controller of the contracts in this bundle.\n"))
        self.assertFalse(self.output.exists())
        self.assertEqual(self.invoke("--signer", WALLET, "--signature", VALUE)[0], 0)

    def test_wrong_safe_never_gets_typed_data(self):
        self.path.write_text(self.bundle.to_json())
        code, _, err = self.invoke("--safe", OWNER_A, "--typed-data", str(self.typed))
        self.assertEqual(code, 2)
        self.assertIn(WALLET, err)
        self.assertFalse(self.typed.exists())
        self.assertEqual(self.invoke("--safe", WALLET, "--typed-data", str(self.typed))[0], 0)
        self.assertTrue(self.typed.is_file())

    def test_bundle_too_large_with_signature(self):
        self.path.write_text(self.bundle.to_json())
        code, _, err = self.invoke("--signer", WALLET, "--signature", "0x" + "ab" * 16384,
                                   "--scheme", "eip1271")
        self.assertEqual((code, err), (
            2, "This bundle is too large to send with its signature; make two smaller bundles.\n"))
        self.assertFalse(self.output.exists())

    def test_bundle_combine_and_controller(self):
        self.path.write_text(self.bundle.to_json())
        rpc, calls = self.fake_rpc(INVALID, MAGIC, number=1)
        with mock.patch("openwatch.sign.Rpc", return_value=rpc) as client:
            for args in (("--safe", OWNER_A, "--combine", *PAIRS),
                         ("--signer", OWNER_A, "--signature", "0x", "--scheme", "eip1271")):
                code, _, err = self.invoke(*args)
                self.assertEqual((code, err.strip()), (2, f"This bundle was made for {WALLET}, not this Safe."))
                self.assertFalse(self.output.exists())
            client.assert_not_called()
            code, _, err = self.invoke(*self.combine, "--rpc", "https://rpc.test")
        self.assertEqual((code, err), (0, ""))
        self.check_sorted_calls(calls, "0x" + message_digest(self.bundle.signing_message()).hex())
        signed = Bundle.from_dict(json.loads(self.output.read_text()))
        self.assertEqual(signed, replace(self.bundle, signature=Signature("eip1271", WALLET, "0x" + SIG_A + SIG_B)))

    def check_sorted_calls(self, calls, digest):
        # cast calldata 'isValidSignature(bytes32,bytes)' with 130 signature bytes.
        header = MAGIC + digest[2:] + "0" * 62 + "40" + "0" * 62 + "82"
        ordered = SIG_A + SIG_B
        self.assertEqual(calls, [
            [{"to": WALLET, "data": header + value + "00" * 30}, "latest"]
            for value in ("aa" + ordered[2:], ordered)
        ])

    def test_practice_checks_both_calls_on_every_rpc_without_saving(self):
        digest = "0x" + message_digest(PRACTICE_TEXT).hex()
        for last, status in ((MAGIC, 0), (INVALID, 2)):
            first, calls = self.fake_rpc(RpcError("execution reverted: GS026"), MAGIC)
            second, more = self.fake_rpc(INVALID, last)
            with mock.patch("openwatch.sign.Rpc", side_effect=[first, second]) as clients, \
                    mock.patch("openwatch.sign._write", side_effect=AssertionError), \
                    mock.patch("openwatch.sign.replace", side_effect=AssertionError):
                code, out, err = self.run_cli(*PRACTICE, *self.combine, "--rpc", "https://a.test",
                                              "--rpc", "https://b.test")
            self.assertEqual(code, status)
            self.assertEqual(clients.call_args_list, [mock.call("https://a.test"), mock.call("https://b.test")])
            self.check_sorted_calls(calls, digest)
            self.assertEqual(calls, more)
            self.assertIn(PRACTICE_NOTICE, out)
            if status:
                self.assertIn("did not accept", err)
                self.assertNotIn("Practice passed", out)
            else:
                self.assertEqual(err, "")
                self.check_device_message(out, 14, digest)
                self.assertIn("Practice passed", out.splitlines())
            self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_practice_refuses_invalid_owner_pairs_before_rpc(self):
        with mock.patch("openwatch.sign.Rpc", side_effect=AssertionError):
            for bad in (OWNER_B + ":" + SIG_A, OWNER_A + ":" + SIG_B, PAIRS[1][:-2]):
                code, out, err = self.run_cli(*PRACTICE, "--safe", WALLET, "--combine", PAIRS[0],
                                              bad, "--rpc", "https://rpc.test")
                self.assertEqual(code, 2)
                self.assertNotIn("Practice passed", out)
                self.assertTrue(err)

    def test_one_owner_with_a_custom_network(self):
        doc = replace(self.flare, chain="custom", chain_id=123456)
        self.path.write_text(doc.to_json())
        rpc, calls = self.fake_rpc(RpcError("execution reverted"), MAGIC, number=123456)
        with mock.patch("openwatch.sign.Rpc", return_value=rpc):
            code, _, err = self.invoke("--safe", WALLET, "--combine", PAIRS[1],
                                       "--rpc", "https://custom.test")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[1][0]["data"].endswith(f"{65:064x}" + SIG_A + "00" * 31))
        self.assertEqual(json.loads(self.output.read_text())["signature"]["value"], "0x" + SIG_A)

    def test_all_rpcs_must_pass_before_overwrite(self):
        target = self.path.with_name("checked.json")
        target.write_text("keep")
        args = (*self.combine, "--rpc", "https://a.test", "--rpc", "https://b.test",
                "--out", str(target))
        for last, force, status in ((INVALID, True, 2), (MAGIC, False, 2), (MAGIC, True, 0)):
            a, first = self.fake_rpc(INVALID, MAGIC, number=1)
            b, second = self.fake_rpc(INVALID, last, number=1)
            with mock.patch("openwatch.sign.Rpc", side_effect=[a, b]) as clients:
                result = self.invoke(*args, *(["--force"] if force else []))
            self.assertEqual(clients.call_args_list, [mock.call("https://a.test"), mock.call("https://b.test")])
            self.assertEqual(len(first), 2)
            self.assertEqual(first, second)
            self.assertEqual(result[0], status)
            if status:
                self.assertEqual(target.read_text(), "keep")
        signed = Receipt.from_dict(json.loads(target.read_text()))
        self.assertEqual(signed.signature, Signature("eip1271", WALLET, "0x" + SIG_A + SIG_B))

    def test_rejections_and_control_failures_never_attach(self):
        reason = "0x08c379a0" + f"{32:064x}{5:064x}" + b"GS020".hex().ljust(64, "0")
        for answers, expected in (
            ((MAGIC + "00" * 28,), "accepted a damaged signature"),
            ((INVALID, INVALID), "did not accept"),
            ((INVALID, MAGIC + "ff" * 28), "unreadable"),
            ((INVALID, RpcError("execution reverted: GS026")), "GS026"),
            ((INVALID, RpcError("execution reverted", data=reason)), "GS020"),
            ((INVALID, RpcError("execution reverted")), "rejected"),
            ((RpcError("offline"),), "could not"),
            ((None,), "could not"),
            (("bad",), "unreadable"),
        ):
            for source, number in (((str(self.path),), 1), (PRACTICE, 14)):
                rpc, calls = self.fake_rpc(*answers, number=number)
                with self.subTest(expected=expected, number=number), mock.patch("openwatch.sign.Rpc", return_value=rpc):
                    code, out, err = self.run_cli(*source, *self.combine, "--rpc", "https://rpc.test")
                    self.assertEqual((code, len(err.splitlines())), (2, 1))
                    if source == PRACTICE:
                        self.assertIn(PRACTICE_NOTICE, out)
                        self.assertNotIn("Practice passed", out)
                    else:
                        self.assertEqual(out, "")
                    self.assertIn(expected.lower(), err.lower())
                    self.assertEqual(len(calls), len(answers))
                    self.assertFalse(self.output.exists())

    def test_wrong_network_never_sends_signatures(self):
        rpc, calls = self.fake_rpc(number=19)
        with mock.patch("openwatch.sign.Rpc", return_value=rpc):
            self.assertEqual(self.invoke(*self.combine)[0], 2)
        self.assertFalse(calls)
        self.assertFalse(self.output.exists())

    def test_already_approved_on_chain(self):
        for doc in (self.receipt, self.contracts):
            self.path.write_text(doc.to_json())
            with mock.patch("openwatch.sign.Rpc", side_effect=AssertionError):
                result = self.invoke("--signer", WALLET, "--scheme", "eip1271", "--signature", "0x")
            self.assertEqual(result[0], 0)
            self.assertEqual(json.loads(self.output.read_text())["signature"]["value"], "0x")
            self.output.unlink()
