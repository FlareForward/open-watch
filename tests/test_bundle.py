import contextlib
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from openwatch import bundle
from openwatch.bundle import Bundle
from openwatch.chains import CHAINS
from openwatch.contract_list import ContractList
from openwatch.receipt import Signature
from openwatch.rpc import RpcError

if __package__:
    from . import test_check_keys as fixtures
else:
    import test_check_keys as fixtures


FIRST = fixtures.PROXY
SECOND = fixtures.IMPLEMENTATION_ADDRESS
SIGNER = fixtures.ADMIN_ADDRESS
SIGNATURE = Signature("eip191", SIGNER, "0x" + "ab" * 65)
DATE = "2026-12-22T00:00:00Z"


class BundleTests(unittest.TestCase):
    def setUp(self):
        chain = fixtures.FakeChain()
        fixtures.add_eip1967_proxy(chain, SIGNER)
        self.first = fixtures.check(chain)
        self.second = replace(self.first, subject=replace(self.first.subject, address=SECOND))
        self.bundle = Bundle(1, "ethereum", 1, "a" * 64, [self.first, self.second], DATE, None)

    def test_signed_round_trip_and_canonical_digest(self):
        data = {
            "bundle_version": 1, "chain": "ethereum", "chain_id": 1,
            "list_digest": "a" * 64, "receipts": [self.first.to_dict(), self.second.to_dict()],
            "made_utc": DATE, "signature": None,
        }
        self.assertEqual(data, self.bundle.to_dict())
        encoded = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        digest = hashlib.sha256(encoded).hexdigest()
        for signature in (None, SIGNATURE, Signature("eip1271", SIGNER, "0x"),
                          Signature("eip1271", SIGNER, "0x" + "cd" * 130)):
            item = replace(self.bundle, signature=signature)
            self.assertEqual(Bundle.from_dict(json.loads(item.to_json())), item)
            self.assertEqual(item.signing_digest(), digest)
            self.assertEqual(item.signing_message(), "Open Watch bundle v1 " + digest)

    def test_field_refusals(self):
        data = self.bundle.to_dict()
        for name in data:
            missing = data.copy()
            del missing[name]
            with self.subTest(name=name), self.assertRaises(ValueError):
                Bundle.from_dict(missing)
        for changes in ({"extra": 1}, {"bundle_version": True}, {"bundle_version": 2},
                        {"chain": "Ethereum"}, {"chain_id": 14}, {"receipts": {}},
                        {"made_utc": "2026-02-29T00:00:00Z"}, {"made_utc": DATE[:-1]},
                        {"signature": {}}, {"signature": dict(scheme="eip191", signer=SIGNER, value="0x")},
                        *({"list_digest": d} for d in (None, "A" * 64, "g" * 64, "a" * 63, "a" * 65))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                Bundle.from_dict({**data, **changes})

    def test_whole_seconds_and_calendar_date(self):
        contracts = ContractList(1, "ethereum", 1, "Team", [FIRST], [], DATE, None)
        for date in ("2026-12-22T24:00:00Z", "2026-02-30T00:00:00Z",
                     "2026-12-22T00:00:00.1Z", "２０26-12-22T00:00:00Z",
                     DATE[:-1], DATE[:-1] + "z"):
            with self.subTest(date=date), self.assertRaisesRegex(ValueError, "read_at utc"):
                replace(self.first, read_at=replace(self.first.read_at, utc=date)).validate()
            with self.subTest(date=date), self.assertRaisesRegex(ValueError, "list date"):
                replace(contracts, made_utc=date).validate()
            with self.subTest(date=date), self.assertRaisesRegex(ValueError, "bundle date"):
                replace(self.bundle, made_utc=date).validate()
        replace(self.bundle, made_utc="2028-02-29T23:59:59Z").validate()

    def test_bundle_chain_is_checked_independently(self):
        # True compares equal to the valid receipt chain ID 1.
        with self.assertRaisesRegex(ValueError, "positive integer"):
            replace(self.bundle, chain_id=True).validate()
        subject = replace(self.first.subject, chain="custom", chain_id=6)
        custom = replace(self.bundle, chain="custom", chain_id=5,
                         receipts=[replace(self.first, subject=subject)])
        with self.assertRaisesRegex(ValueError, "bundle's chain"):
            custom.validate()
        replace(custom, chain_id=6).validate()

    def test_signature_must_match_controller(self):
        for scheme, value in (("eip191", SIGNATURE.value), ("eip1271", "0x")):
            signature = Signature(scheme, fixtures.OWNER_ADDRESS, value)
            with self.subTest(scheme=scheme), self.assertRaisesRegex(
                    ValueError, "The signer must be the controller of the contracts in this bundle"):
                Bundle.from_dict(replace(self.bundle, signature=signature).to_dict())

    def test_missing_controller_requires_no_upgrade_path(self):
        unknown = replace(self.first.control, kind="unknown", controller=None, path=[])
        multisig = replace(unknown, kind="multisig", signers_required=2, signers_total=3)
        for control in (unknown, multisig):
            receipt = replace(self.first, control=control)
            receipt.validate()
            with self.subTest(kind=control.kind), self.assertRaisesRegex(
                    ValueError, "Only contracts with no upgrade path can be in a bundle without a controller"):
                replace(self.bundle, receipts=[receipt]).validate()

    def test_minimal_clone_without_controller(self):
        chain = fixtures.FakeChain()
        chain.code[FIRST] = "0x" + fixtures.MINIMAL_PREFIX + SECOND[2:] + fixtures.MINIMAL_SUFFIX
        chain.code[SECOND] = "0x6011"
        clone = fixtures.check(chain)
        self.assertEqual((clone.code.proxy_kind, clone.control.kind), ("minimal", "none"))
        replace(self.bundle, receipts=[clone]).validate()
        forged = replace(clone, code=replace(clone.code, proxy_kind="eip1967"))
        with self.assertRaisesRegex(ValueError, "proxy with an upgrade slot"):
            replace(self.bundle, receipts=[forged]).validate()

    def test_receipt_refusals(self):
        chain = fixtures.FakeChain()
        fixtures.add_eip1967_proxy(chain, fixtures.OWNER_ADDRESS)
        other = replace(fixtures.check(chain), subject=self.second.subject)
        chain.failed_read = ("eth_blockNumber", [])
        gray = fixtures.check(chain)
        self.assertEqual(gray.answer.color, "GRAY")
        wrong = replace(self.first, subject=replace(self.first.subject, chain="flare", chain_id=14))
        for items, message in (
            ([], "at least one"), ([self.second, self.first], "Sort"),
            ([self.first, self.first], "only once"), ([self.first, other], "separate bundle"),
            ([wrong], "chain"), ([gray], "GRAY"),
            ([replace(self.first, signature=SIGNATURE)], "Receipts inside a bundle are unsigned"),
        ):
            candidate = replace(self.bundle, receipts=items)
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, message):
                    candidate.to_json()
                with self.assertRaisesRegex(ValueError, message):
                    Bundle.from_dict(candidate.to_dict())

    def test_count_and_byte_boundaries(self):
        items = [replace(self.first, subject=replace(self.first.subject, address=f"0x{i:040x}"))
                 for i in range(1, 22)]
        replace(self.bundle, receipts=items[:20]).validate()
        with self.assertRaisesRegex(ValueError, "at most 20"):
            replace(self.bundle, receipts=items).validate()
        padding = 30000 - len(self.bundle.to_json().encode())
        for extra in (0, 1):
            answer = replace(self.first.answer, sentence=self.first.answer.sentence + "!" * (padding + extra))
            candidate = replace(self.bundle, receipts=[replace(self.first, answer=answer), self.second],
                                signature=SIGNATURE)
            if extra:
                with self.assertRaisesRegex(ValueError, "two smaller bundles"):
                    candidate.signing_digest()
            else:
                candidate.validate()

    def test_no_controller_and_shared_controller(self):
        chain = fixtures.FakeChain()
        chain.code[FIRST] = "0x6001"
        plain = fixtures.check(chain)
        self.assertEqual(plain.control.kind, "none")
        for receipts, controller in (([plain], None), ([plain, self.second], SIGNER)):
            item = replace(self.bundle, receipts=receipts, signature=SIGNATURE)
            item.validate()
            self.assertEqual(item.controller(), controller)


class MakeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.out = self.root / "bundle.json"
        self.path = self.root / "list.json"
        self.contracts = ContractList(1, "ethereum", 1, "Team", [FIRST, SECOND],
                                      [fixtures.OWNER_ADDRESS], DATE, SIGNATURE)
        self.path.write_text(self.contracts.to_json())
        self.chain = fixtures.FakeChain()
        fixtures.add_eip1967_proxy(self.chain, SIGNER)
        patch = mock.patch("openwatch.rpc.Rpc", return_value=fixtures.rpc_for(self.chain))
        self.rpc = patch.start()
        self.addCleanup(patch.stop)

    def invoke(self, *args, signer=SIGNER, chain="ethereum"):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch("openwatch.check_keys._default_explorer_transport", side_effect=AssertionError):
            code = bundle.main(["make", "--chain", chain, "--signer", signer,
                                "--list", str(self.path), "--out", str(self.out), *args])
        return code, out.getvalue(), err.getvalue()

    def refusal(self, *args, **kwargs):
        code, out, err = self.invoke(*args, **kwargs)
        self.assertEqual((code, out), (2, ""))
        self.assertFalse(self.out.exists())
        return err

    def test_all_live_default(self):
        code, out, err = self.invoke()
        self.assertEqual((code, err), (0, ""))
        self.rpc.assert_called_once_with(CHAINS["ethereum"]["rpc"])
        result = Bundle.from_dict(json.loads(self.out.read_text()))
        self.assertIsNone(result.signature)
        self.assertEqual(result.list_digest, self.contracts.signing_digest())
        self.assertEqual([r.subject.address for r in result.receipts], [FIRST, SECOND])
        self.assertEqual(result.controller(), SIGNER)
        self.assertEqual(out.splitlines(), [
            f"{FIRST} list RED {fixtures.RED_SENTENCE}",
            f"{SECOND} list GREEN {fixtures.NO_UPGRADE_SENTENCE}",
            f"Bundle of 2 contracts for signer {SIGNER}. Next: python3 -m openwatch.sign {self.out} ...",
        ])

    def test_sources_and_overwrite(self):
        code, out, _ = self.invoke("--address", SECOND, "--rpc", "https://rpc.invalid")
        self.assertEqual(code, 0)
        self.rpc.assert_called_once_with("https://rpc.invalid")
        self.assertIn(f"{SECOND} command line GREEN", out)
        self.assertNotIn(FIRST, out)
        original = self.out.read_bytes()
        self.assertEqual(self.invoke()[0], 2)
        self.assertEqual(self.out.read_bytes(), original)
        path = self.root / "deploy.json"
        path.write_text(json.dumps({"live": FIRST}))
        code, out, _ = self.invoke("--from", str(path), "--key", "live", "--force")
        self.assertEqual(code, 0)
        self.assertIn(f"{FIRST} deploy.json:$.live RED", out)

    def test_refusals_before_reading(self):
        path = self.root / "tests" / "deploy.json"
        path.parent.mkdir()
        path.write_text(json.dumps({"address": FIRST}))
        self.assertIn("test files", self.refusal("--from", str(path)))
        for address, message in ((fixtures.OWNER_ADDRESS, "retired"), (SIGNER, "not")):
            self.assertIn(f"{address} is {message} on the signed list", self.refusal("--address", address))
        self.assertIn("chain", self.refusal(chain="flare"))
        self.path.write_text(replace(self.contracts, signature=None).to_json())
        self.assertIn("Use the signed list the record accepted.", self.refusal())
        live = [f"0x{i:040x}" for i in range(1, 22)]
        self.path.write_text(replace(self.contracts, live=live).to_json())
        self.assertIn("at most 20 contracts per bundle", self.refusal())
        self.rpc.assert_not_called()

    def test_output_checked_before_rpc(self):
        self.out.write_text("keep")
        self.assertEqual(self.invoke()[0], 2)
        self.assertEqual(self.out.read_text(), "keep")
        self.out = self.root
        for args in ((), ("--force",)):
            self.assertEqual(self.invoke(*args)[0], 2)
        self.rpc.assert_not_called()

    def test_oversized_list_integer_has_a_plain_error(self):
        self.path.write_text('{"list_version":' + "9" * 5000 + "}")
        self.assertEqual(self.refusal(), "Could not read the list file as an Open Watch list.\n")
        self.rpc.assert_not_called()

    def test_oversized_source_integer_has_a_plain_error(self):
        source = self.root / "deployment.json"
        source.write_text('{"address":' + "9" * 5000 + "}")
        self.assertNotIn("int_max_str_digits", self.refusal("--from", str(source)))
        self.rpc.assert_not_called()

    def test_unknown_controller_names_address_and_answer(self):
        del self.chain.storage[(FIRST, fixtures.EIP1967_ADMIN_SLOT)]
        self.assertIn(f"{FIRST} RED {fixtures.UNKNOWN_SENTENCE}", self.refusal())

    def test_wrong_network(self):
        self.chain.chain_id = 14
        err = self.refusal()
        for address in (FIRST, SECOND):
            self.assertIn(f"{address} GRAY", err)
        self.assertEqual(err.count("could not be read on this chain"), 2)

    def test_read_failures_are_collected(self):
        del self.chain.code[SECOND]
        err = self.refusal(signer=fixtures.OWNER_ADDRESS)
        self.assertIn(f"{FIRST} is controlled by {SIGNER}", err)
        self.assertIn(f"{SECOND} has no contract code", err)
        self.assertTrue(err.endswith("Make a separate bundle for each signer.\n"))
        self.rpc.return_value.transport = mock.Mock(side_effect=TimeoutError)
        err = self.refusal()
        for address in (FIRST, SECOND):
            self.assertIn(f"{address} GRAY", err)
        with mock.patch("openwatch.check_keys.run_check", side_effect=RpcError("untrusted")):
            err = self.refusal()
            self.assertEqual(err.count("RPC error"), 2)
            self.assertNotIn("untrusted", err)
