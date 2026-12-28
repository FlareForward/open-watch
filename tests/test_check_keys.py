import contextlib
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import runpy
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error

from openwatch import __version__
from openwatch.check_keys import (
    ADMIN,
    DELAY,
    EIP1967_ADMIN_SLOT,
    EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT,
    GET_MIN_DELAY,
    GET_DELAY,
    GET_MODULES,
    GET_MODULES_PAGINATED,
    GET_OWNERS,
    GET_THRESHOLD,
    GRAY_SENTENCE,
    IMPLEMENTATION,
    MINIMAL_PREFIX,
    MINIMAL_SUFFIX,
    MINIMUM_DELAY,
    NO_UPGRADE_SENTENCE,
    ONE_OF_MANY_SENTENCE,
    OWNER,
    PENDING_ADMIN,
    PENDING_ADMIN_SENTENCE,
    PENDING_OWNER,
    PROXIABLE_UUID,
    RED_FIX,
    RED_SENTENCE,
    ROLE_MEMBER_COUNT,
    SAFE_SINGLETONS,
    UNKNOWN_SENTENCE,
    UNRECOGNIZED_SENTENCE,
    ZERO_DELAY_SENTENCE,
    ZERO_DELAY_FIX,
    ZEPPELINOS_ADMIN_SLOT,
    ZEPPELINOS_IMPLEMENTATION_SLOT,
    _default_explorer_transport,
    _fix_line,
    main,
    run_check,
)
from openwatch.rpc import MAX_RESPONSE_BYTES, Rpc, RpcError
from openwatch.receipt import Receipt


PROXY = "0x1111111111111111111111111111111111111111"
ADMIN_ADDRESS = "0x2222222222222222222222222222222222222222"
OWNER_ADDRESS = "0x3333333333333333333333333333333333333333"
IMPLEMENTATION_ADDRESS = "0x4444444444444444444444444444444444444444"
BEACON_ADDRESS = "0x5555555555555555555555555555555555555555"
SAFE_ADDRESS = "0x6666666666666666666666666666666666666666"
SINGLETON = next(iter(SAFE_SINGLETONS))
TIMELOCK_ADDRESS = "0x7777777777777777777777777777777777777777"
SECOND_OWNER = "0x8888888888888888888888888888888888888888"


def encode_address(address):
    return "0x" + ("0" * 24) + address[2:]


def encode_uint(value):
    return "0x" + format(value, "064x")


def encode_owners(addresses):
    words = [format(32, "064x"), format(len(addresses), "064x")]
    words.extend(("0" * 24) + address[2:] for address in addresses)
    return "0x" + "".join(words)


def encode_modules(addresses):
    words = [format(64, "064x"), format(1, "064x"), format(len(addresses), "064x")]
    words.extend(("0" * 24) + address[2:] for address in addresses)
    return "0x" + "".join(words)


def modules_call():
    return GET_MODULES_PAGINATED + format(1, "064x") + format(10, "064x")


def metadata_trailer(metadata):
    return metadata + format(len(bytes.fromhex(metadata)), "04x")


def solc_metadata_with_96_byte_value():
    value = "00f4" + ("00" * 94)
    return "a164736f6c635860" + value


class FakeChain:
    def __init__(self, unknown_selectors_return_empty=False):
        self.code = {}
        self.storage = {}
        self.calls = {}
        self.call_errors = {}
        self.failed_read = None
        self.block = 12345
        self.chain_id = 1
        self.payloads = []
        self.unknown_selectors_return_empty = unknown_selectors_return_empty

    def transport(self, payload):
        self.payloads.append(payload)
        method = payload["method"]
        params = payload["params"]
        if (method, params) == self.failed_read:
            return {
                "jsonrpc": "2.0",
                "id": payload["id"],
                "error": {"code": -32000, "message": "state unavailable"},
            }
        if method == "eth_getCode":
            result = self.code.get(params[0], "0x")
        elif method == "eth_getStorageAt":
            result = self.storage.get((params[0], params[1]), "0x" + ("0" * 64))
        elif method == "eth_call":
            call = params[0]
            key = (call["to"], call["data"])
            if key in self.call_errors:
                code, message = self.call_errors[key]
                return {
                    "jsonrpc": "2.0",
                    "id": payload["id"],
                    "error": {"code": code, "message": message},
                }
            if key not in self.calls:
                if self.unknown_selectors_return_empty:
                    return {
                        "jsonrpc": "2.0",
                        "id": payload["id"],
                        "result": "0x",
                    }
                return {
                    "jsonrpc": "2.0",
                    "id": payload["id"],
                    "error": {"code": 3, "message": "execution reverted"},
                }
            result = self.calls[key]
        elif method == "eth_blockNumber":
            result = hex(self.block)
        elif method == "eth_chainId":
            result = hex(self.chain_id)
        else:
            raise AssertionError(f"Unexpected method: {method}")
        return {"jsonrpc": "2.0", "id": payload["id"], "result": result}


def rpc_for(chain):
    return Rpc("https://rpc.test", transport=chain.transport)


def add_eip1967_proxy(chain, admin):
    chain.code[PROXY] = "0x6000"
    chain.code[IMPLEMENTATION_ADDRESS] = "0x6001"
    chain.storage[(PROXY, EIP1967_IMPLEMENTATION_SLOT)] = encode_address(
        IMPLEMENTATION_ADDRESS
    )
    chain.storage[(PROXY, EIP1967_ADMIN_SLOT)] = encode_address(admin)


def add_safe(test, chain, address=SAFE_ADDRESS, *, threshold=2,
             owners=(ADMIN_ADDRESS, OWNER_ADDRESS, SECOND_OWNER)):
    # Pin only these synthetic runtimes for this test.
    proxy_code = bytes.fromhex("6002")
    singleton_code = bytes.fromhex("6005")
    pins = mock.patch.multiple(
        "openwatch.check_keys",
        SAFE_PROXY_HASHES={hashlib.sha256(proxy_code).hexdigest()},
        SAFE_SINGLETONS={SINGLETON: hashlib.sha256(singleton_code).hexdigest()},
    )
    pins.start()
    test.addCleanup(pins.stop)
    chain.code[address] = "0x" + proxy_code.hex()
    chain.storage[(address, "0x0")] = encode_address(SINGLETON)
    chain.code[SINGLETON] = "0x" + singleton_code.hex()
    chain.calls[(address, GET_THRESHOLD)] = encode_uint(threshold)
    chain.calls[(address, GET_OWNERS)] = encode_owners(owners)


def check(chain):
    receipt = run_check(PROXY, rpc_for(chain), "ethereum").receipt
    receipt.validate()
    if re.search(r"\b0 hours\b", receipt.answer.sentence):
        raise AssertionError("A receipt must not describe a zero-hour wait.")
    return receipt


FIXTURES = Path(__file__).parent / "fixtures"


class FactoryTests(unittest.TestCase):
    def check_runtimes(self, factory, child):
        chain = FakeChain()
        chain.code[PROXY] = "0x" + factory
        self.assertIn(bytes.fromhex(child), bytes.fromhex(factory))
        receipt = check(chain)
        self.assertFalse(receipt.code.is_proxy)
        self.assertEqual(receipt.answer.color, "GREEN")
        self.assertEqual(receipt.answer.sentence, NO_UPGRADE_SENTENCE)

        chain.code[PROXY] = "0x" + child
        receipt = check(chain)
        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, UNRECOGNIZED_SENTENCE)

    def test_saved_runtimes(self):
        # solc 0.8.37 --metadata-hash none --combined-json bin-runtime Factory.sol
        self.check_runtimes(
            (FIXTURES / "Factory.hex").read_text().strip(),
            (FIXTURES / "Child.hex").read_text().strip(),
        )

    def test_compiled_runtimes(self):
        # Reuse compiler discovery from a source check, including OPENWATCH_SOLC.
        checks = FIXTURES.parents[1] / "checks"
        detector = checks / "partial-decode-liability-omission-audit" / "check.py"
        with mock.patch.object(sys, "path", sys.path.copy()):
            discover = runpy.run_path(str(detector))["discover_compilers"]
            compilers = [c for c in discover() if c.version[:2] == (0, 8)]
        if not compilers:
            self.skipTest("No local Solidity 0.8 compiler found.")
        for flags in ([], ["--optimize"]):
            with self.subTest(flags=flags):
                result = subprocess.run(
                    [compilers[-1].path, *flags, "--metadata-hash", "none",
                     "--combined-json", "bin-runtime", "Factory.sol"],
                    cwd=FIXTURES, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                contracts = json.loads(result.stdout)["contracts"]
                self.check_runtimes(
                    contracts["Factory.sol:Factory"]["bin-runtime"],
                    contracts["Factory.sol:Child"]["bin-runtime"],
                )

    def test_copy_ranges_and_unknown_operands(self):
        cases = (
            ("600160075f3900f4", "GREEN"),  # destination zero
            ("600160075f3900f4f4", "RED"),  # end is exclusive
            ("600160075f39f4f4", "RED"),  # before the range
            ("6001600d5f396001600e5f3900f4f4", "GREEN"),  # two children
            ("60015f60073900f4", "RED"),  # only the destination points at f4
            ("6001365f3900f4", "RED"),  # dynamic source
            ("3660065f3900f4", "RED"),  # dynamic length
            ("6001600e5f505f505f505f390000f4", "RED"),  # length too old
            ("6001600c5f505f5060405139f4", "GREEN"),  # eighth instruction
            ("600160075f3800f4", "RED"),  # no copy
        )
        for code, expected in cases:
            with self.subTest(code=code):
                chain = FakeChain()
                chain.code[PROXY] = "0x" + code
                self.assertEqual(check(chain).answer.color, expected)

    def test_factory_does_not_hide_proxy_storage(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x" + (FIXTURES / "Factory.hex").read_text().strip()
        chain.storage[(PROXY, EIP1967_ADMIN_SLOT)] = encode_address(ADMIN_ADDRESS)
        self.assertEqual(check(chain).answer.color, "RED")
        chain.storage[(PROXY, EIP1967_IMPLEMENTATION_SLOT)] = encode_address(
            IMPLEMENTATION_ADDRESS
        )
        self.assertEqual(check(chain).code.proxy_kind, "eip1967")


class UpgradeWaitTests(unittest.TestCase):
    def subject(self, owner=OWNER_ADDRESS, *, beacon=False):
        chain = FakeChain()
        chain.code[PROXY] = "0x6007"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6008"
        if beacon:
            chain.calls[(PROXY, IMPLEMENTATION)] = encode_address(IMPLEMENTATION_ADDRESS)
        else:
            chain.storage[(PROXY, EIP1967_IMPLEMENTATION_SLOT)] = encode_address(
                IMPLEMENTATION_ADDRESS
            )
            chain.calls[(IMPLEMENTATION_ADDRESS, PROXIABLE_UUID)] = encode_uint(1)
        if owner:
            chain.calls[(PROXY, OWNER)] = encode_address(owner)
        if owner == SAFE_ADDRESS:
            add_safe(self, chain)
        return chain

    def test_multisig_wait_at_pinned_block(self):
        chain = self.subject(SAFE_ADDRESS)
        chain.calls[(PROXY, "0x7e48d4ea")] = encode_uint(72 * 3600)
        receipt = check(chain)
        self.assertEqual(receipt.control.kind, "multisig")
        self.assertEqual(receipt.control.delay_seconds, 72 * 3600)
        self.assertEqual(receipt.answer.color, "YELLOW")
        self.assertEqual(
            receipt.answer.sentence,
            "Partly. It takes 2 of 3 signers, and the contract makes every upgrade "
            "wait 72 hours in public first.",
        )
        calls = [p["params"] for p in chain.payloads if p["method"] == "eth_call"
                 and p["params"][0]["data"] in ("0x7e48d4ea", "0x47fe8b1d")]
        self.assertEqual(calls, [[{"to": PROXY, "data": "0x7e48d4ea"}, hex(chain.block)]])

    def test_constant_after_revert_and_wait_boundaries(self):
        for seconds, color, duration in (
            (1, "YELLOW", "less than one hour"),
            (3600, "YELLOW", "1 hour"),
            (86399, "YELLOW", "23 hours"),
            (86400, "YELLOW", "24 hours"),
            (315360000, "YELLOW", "3650 days"),
        ):
            with self.subTest(seconds=seconds):
                chain = self.subject()
                chain.calls[(PROXY, "0x47fe8b1d")] = encode_uint(seconds)
                receipt = check(chain)
                self.assertEqual(receipt.control.kind, "one_key")
                self.assertEqual(receipt.control.delay_seconds, seconds)
                self.assertEqual(receipt.answer.color, color)
                self.assertEqual(
                    receipt.answer.sentence,
                    "Partly. One wallet key controls upgrades, and the contract makes "
                    f"every upgrade wait {duration} in public first.",
                )

    def test_zero_wait_preserves_instant_answers(self):
        for owner in (OWNER_ADDRESS, SAFE_ADDRESS):
            chain = self.subject(owner)
            instant = check(chain)
            chain.calls[(PROXY, "0x7e48d4ea")] = encode_uint(0)
            receipt = check(chain)
            self.assertEqual(receipt.answer, instant.answer)
            self.assertEqual(receipt.control.delay_seconds, 0)

    def test_bad_wait_is_not_a_revert(self):
        for value in ("0x", "0x01", "0x1", "0x" + "z" * 64,
                      encode_uint(315360001), encode_uint(86400) + "00"):
            with self.subTest(value=value):
                chain = self.subject()
                chain.calls[(PROXY, "0x7e48d4ea")] = value
                chain.calls[(PROXY, "0x47fe8b1d")] = encode_uint(86400)
                receipt = check(chain)
                self.assertIsNone(receipt.control.delay_seconds)
                self.assertEqual(receipt.answer.sentence, RED_SENTENCE)

    def test_wait_node_error_stays_gray(self):
        chain = self.subject()
        chain.call_errors[(PROXY, "0x7e48d4ea")] = (-32000, "node offline")
        self.assertEqual(check(chain).answer.color, "GRAY")

    def test_saved_results_keep_the_wait_and_reject_false_clearance(self):
        for beacon in (False, True):
            for owner in (None, OWNER_ADDRESS, SAFE_ADDRESS):
                with self.subTest(beacon=beacon, owner=owner):
                    chain = self.subject(owner, beacon=beacon)
                    chain.calls[(PROXY, "0x7e48d4ea")] = encode_uint(3600)
                    receipt = check(chain)
                    data = json.loads(receipt.to_json())
                    self.assertEqual(Receipt.from_dict(data), receipt)
                    self.assertEqual(data["control"]["delay_seconds"], 3600)
                    data["answer"]["color"] = "GREEN"
                    with self.assertRaises(ValueError):
                        Receipt.from_dict(data)

    def test_pending_multisig_can_outweigh_a_long_wait(self):
        chain = self.subject(SAFE_ADDRESS)
        chain.calls[(PROXY, OWNER)] = encode_address(OWNER_ADDRESS)
        chain.calls[(PROXY, PENDING_OWNER)] = encode_address(SAFE_ADDRESS)
        chain.calls[(PROXY, "0x7e48d4ea")] = encode_uint(86400)
        receipt = check(chain)
        # One key behind a one-day wait is already YELLOW, so the pending
        # multisig is not worse and does not take over the answer.
        self.assertEqual(receipt.answer.color, "YELLOW")
        self.assertIsNone(receipt.control.decided_by)

    def test_transparent_admin_does_not_inherit_the_implementation_wait(self):
        chain = self.subject(SAFE_ADDRESS)
        chain.storage[(PROXY, EIP1967_ADMIN_SLOT)] = encode_address(ADMIN_ADDRESS)
        chain.calls[(PROXY, "0x7e48d4ea")] = encode_uint(86400)
        receipt = check(chain)
        self.assertIsNone(receipt.control.delay_seconds)
        self.assertEqual(receipt.answer.color, "RED")

    def test_wait_cannot_clear_unknown_or_pending_control(self):
        for beacon in (False, True):
            chain = self.subject(None, beacon=beacon)
            chain.calls[(PROXY, "0x7e48d4ea")] = encode_uint(86400)
            receipt = check(chain)
            self.assertEqual(receipt.control.kind, "unknown")
            self.assertEqual(receipt.control.delay_seconds, 86400)
            self.assertEqual(receipt.answer.color, "RED")
            self.assertTrue(receipt.answer.sentence.endswith(UNKNOWN_SENTENCE))
            chain.calls[(PROXY, OWNER)] = encode_address(OWNER_ADDRESS)
            chain.calls[(PROXY, PENDING_OWNER)] = encode_address(SECOND_OWNER)
            receipt = check(chain)
            self.assertEqual(receipt.answer.color, "RED")
            self.assertEqual(receipt.control.decided_by, SECOND_OWNER)

    def test_beacon_owner_and_fingerprints(self):
        chain = self.subject(beacon=True)
        chain.code[OWNER_ADDRESS] = "0x6002"
        chain.calls[(OWNER_ADDRESS, OWNER)] = encode_address(SECOND_OWNER)
        receipt = check(chain)
        self.assertFalse(receipt.code.is_proxy)
        self.assertEqual(receipt.code.proxy_kind, "none")
        self.assertEqual(receipt.code.implementation, IMPLEMENTATION_ADDRESS)
        self.assertEqual(receipt.code.implementation_code_sha256,
                         hashlib.sha256(bytes.fromhex("6008")).hexdigest())
        self.assertEqual(receipt.code.proxy_code_sha256,
                         hashlib.sha256(bytes.fromhex("6007")).hexdigest())
        self.assertEqual(receipt.control.path, [OWNER_ADDRESS, SECOND_OWNER])
        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(
            receipt.answer.sentence,
            "This is a beacon: whoever controls it can change the code of every "
            "contract that points at it. " + RED_SENTENCE,
        )

    def test_beacon_wait_and_nested_proxy(self):
        chain = self.subject(SAFE_ADDRESS, beacon=True)
        chain.calls[(PROXY, "0x7e48d4ea")] = encode_uint(86400)
        receipt = check(chain)
        self.assertEqual(receipt.answer.color, "YELLOW")
        self.assertIn("points at it. Partly. It takes 2 of 3 signers", receipt.answer.sentence)
        self.assertEqual(receipt.control.delay_seconds, 86400)
        chain.storage[(IMPLEMENTATION_ADDRESS, EIP1967_ADMIN_SLOT)] = encode_address(
            ADMIN_ADDRESS
        )
        receipt = check(chain)
        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.control.decided_by, IMPLEMENTATION_ADDRESS)

    def test_beacon_requires_code_and_cannot_hide_delegation(self):
        chain = self.subject(beacon=True)
        del chain.code[IMPLEMENTATION_ADDRESS]
        self.assertEqual(check(chain).answer.sentence, NO_UPGRADE_SENTENCE)
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6008"
        chain.code[PROXY] = "0xf4"
        self.assertEqual(check(chain).answer.sentence, UNRECOGNIZED_SENTENCE)


class CheckKeysTests(unittest.TestCase):
    def test_one_key_is_red(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, RED_SENTENCE)
        self.assertEqual(receipt.control.kind, "one_key")
        self.assertEqual(receipt.control.path, [ADMIN_ADDRESS])

    def test_multisig_without_timelock_is_yellow(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, SAFE_ADDRESS)
        add_safe(self, chain)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "YELLOW")
        self.assertEqual(receipt.control.kind, "multisig")
        self.assertEqual(receipt.control.signers_required, 2)
        self.assertEqual(receipt.control.signers_total, 3)
        self.assertEqual(
            receipt.answer.sentence,
            "Partly. It takes 2 signers, but once they agree the change is instant.",
        )

    def test_multisig_lookalikes_are_unknown(self):
        for mismatch in ("proxy code", "singleton address", "singleton code"):
            with self.subTest(mismatch=mismatch):
                chain = FakeChain()
                add_eip1967_proxy(chain, SAFE_ADDRESS)
                add_safe(self, chain)
                chain.calls[(SAFE_ADDRESS, modules_call())] = encode_modules([])
                if mismatch == "proxy code":
                    chain.code[SAFE_ADDRESS] = "0x60ff"
                elif mismatch == "singleton address":
                    chain.storage[(SAFE_ADDRESS, "0x0")] = encode_address(SECOND_OWNER)
                    chain.code[SECOND_OWNER] = chain.code[SINGLETON]
                else:
                    chain.code[SINGLETON] = "0x60ff"

                receipt = check(chain)

                self.assertEqual(receipt.control.kind, "unknown")
                self.assertEqual(receipt.answer.color, "RED")
                self.assertEqual(receipt.answer.sentence, UNKNOWN_SENTENCE)

    def test_safe_uses_low_twenty_bytes_of_slot_zero(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, SAFE_ADDRESS)
        add_safe(self, chain)
        chain.storage[(SAFE_ADDRESS, "0x0")] = "0x" + "ff" * 12 + SINGLETON[2:]

        self.assertEqual(check(chain).control.kind, "multisig")

    def test_safe_read_errors_are_gray(self):
        for method, params in (
            ("eth_getStorageAt", [SAFE_ADDRESS, "0x0"]),
            ("eth_getCode", [SINGLETON]),
        ):
            with self.subTest(method=method):
                chain = FakeChain()
                add_eip1967_proxy(chain, SAFE_ADDRESS)
                add_safe(self, chain)
                chain.failed_read = (method, params + [hex(chain.block)])

                receipt = check(chain)

                self.assertEqual(receipt.answer.color, "GRAY")
                self.assertEqual(receipt.answer.sentence, GRAY_SENTENCE)
                self.assertNotEqual(receipt.control.kind, "multisig")

    def test_one_of_many_multisig_is_one_key_red(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, SAFE_ADDRESS)
        add_safe(self, chain, threshold=1)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.control.kind, "multisig")
        self.assertEqual(receipt.control.signers_required, 1)
        self.assertEqual(receipt.control.signers_total, 3)
        self.assertEqual(receipt.answer.sentence, ONE_OF_MANY_SENTENCE)

    def test_multisig_with_empty_module_list_stays_multisig(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, SAFE_ADDRESS)
        add_safe(self, chain)
        chain.calls[(SAFE_ADDRESS, modules_call())] = encode_modules([])

        receipt = check(chain)

        self.assertEqual(receipt.control.kind, "multisig")
        self.assertEqual(receipt.answer.color, "YELLOW")

    def test_multisig_with_a_module_is_unknown(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, SAFE_ADDRESS)
        add_safe(self, chain)
        chain.calls[(SAFE_ADDRESS, modules_call())] = encode_modules([OWNER_ADDRESS])

        receipt = check(chain)

        self.assertEqual(receipt.control.kind, "unknown")
        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, UNKNOWN_SENTENCE)

    def test_old_safe_get_modules_lists_module_is_unknown(self):
        chain = FakeChain(unknown_selectors_return_empty=True)
        add_eip1967_proxy(chain, SAFE_ADDRESS)
        add_safe(self, chain)
        chain.calls[(SAFE_ADDRESS, GET_MODULES)] = encode_owners([OWNER_ADDRESS])

        receipt = check(chain)

        self.assertEqual(receipt.control.kind, "unknown")
        self.assertEqual(receipt.answer.color, "RED")

    def test_old_safe_get_modules_empty_or_absent_stays_multisig(self):
        for old_modules in (encode_owners([]), None):
            with self.subTest(old_modules=old_modules):
                chain = FakeChain(unknown_selectors_return_empty=True)
                add_eip1967_proxy(chain, SAFE_ADDRESS)
                add_safe(self, chain)
                if old_modules is not None:
                    chain.calls[(SAFE_ADDRESS, GET_MODULES)] = old_modules

                receipt = check(chain)

                self.assertEqual(receipt.control.kind, "multisig")
                self.assertEqual(receipt.answer.color, "YELLOW")

    def test_inconsistent_multisig_counts_are_unknown(self):
        for threshold in (0, 4):
            with self.subTest(threshold=threshold):
                chain = FakeChain()
                add_eip1967_proxy(chain, SAFE_ADDRESS)
                add_safe(self, chain, threshold=threshold)

                receipt = check(chain)

                self.assertEqual(receipt.control.kind, "unknown")
                self.assertEqual(receipt.answer.color, "RED")

    def test_timelock_of_48_hours_is_green(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6003"
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "GREEN")
        self.assertEqual(receipt.control.kind, "timelock")
        self.assertEqual(receipt.control.delay_seconds, 48 * 60 * 60)
        self.assertEqual(
            receipt.answer.sentence,
            "No. Any change must wait at least 48 hours in public before it takes effect.",
        )

    def test_delay_on_path_does_not_override_final_one_key(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6003"
        chain.calls[(TIMELOCK_ADDRESS, OWNER)] = encode_address(ADMIN_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, RED_SENTENCE)
        self.assertEqual(receipt.control.kind, "one_key")
        self.assertIsNone(receipt.control.delay_seconds)

    def test_no_proxy_is_green(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6004"

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "GREEN")
        self.assertFalse(receipt.code.is_proxy)
        self.assertEqual(receipt.code.proxy_kind, "none")
        self.assertEqual(receipt.control.kind, "none")
        self.assertEqual(
            receipt.answer.sentence,
            "No. This contract has no upgrade path. Its code cannot be replaced.",
        )

    def test_beacon_proxy(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6005"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6006"
        chain.storage[(PROXY, EIP1967_BEACON_SLOT)] = encode_address(BEACON_ADDRESS)
        chain.calls[(BEACON_ADDRESS, IMPLEMENTATION)] = encode_address(
            IMPLEMENTATION_ADDRESS
        )
        chain.calls[(BEACON_ADDRESS, OWNER)] = encode_address(ADMIN_ADDRESS)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.code.proxy_kind, "beacon")
        self.assertEqual(receipt.code.implementation, IMPLEMENTATION_ADDRESS)
        self.assertIsNone(receipt.control.admin)
        self.assertEqual(receipt.control.path, [ADMIN_ADDRESS])

    def test_beacon_without_readable_implementation_is_unknown(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6005"
        chain.storage[(PROXY, EIP1967_BEACON_SLOT)] = encode_address(BEACON_ADDRESS)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, UNKNOWN_SENTENCE)
        self.assertEqual(receipt.code.proxy_kind, "beacon")
        self.assertIsNone(receipt.code.implementation)
        self.assertEqual(receipt.control.kind, "unknown")

    def test_beacon_that_is_a_proxy_with_key_admin_is_red(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6005"
        chain.code[BEACON_ADDRESS] = "0x6006"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6007"
        chain.code[TIMELOCK_ADDRESS] = "0x6008"
        chain.storage[(PROXY, EIP1967_BEACON_SLOT)] = encode_address(BEACON_ADDRESS)
        chain.calls[(BEACON_ADDRESS, IMPLEMENTATION)] = encode_address(
            IMPLEMENTATION_ADDRESS
        )
        chain.calls[(BEACON_ADDRESS, OWNER)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)
        chain.storage[(BEACON_ADDRESS, EIP1967_ADMIN_SLOT)] = encode_address(
            OWNER_ADDRESS
        )

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, RED_SENTENCE)
        self.assertEqual(receipt.control.decided_by, BEACON_ADDRESS)

    def test_beacon_proxy_admin_slot_is_assessed(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6005"
        chain.code[BEACON_ADDRESS] = "0x6006"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6007"
        chain.code[TIMELOCK_ADDRESS] = "0x6008"
        chain.storage[(PROXY, EIP1967_BEACON_SLOT)] = encode_address(BEACON_ADDRESS)
        chain.storage[(PROXY, EIP1967_ADMIN_SLOT)] = encode_address(OWNER_ADDRESS)
        chain.calls[(BEACON_ADDRESS, IMPLEMENTATION)] = encode_address(
            IMPLEMENTATION_ADDRESS
        )
        chain.calls[(BEACON_ADDRESS, OWNER)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, RED_SENTENCE)
        self.assertEqual(receipt.control.pending, OWNER_ADDRESS)
        self.assertEqual(receipt.control.decided_by, OWNER_ADDRESS)

    def test_uups_proxy(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6007"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6008"
        chain.storage[(PROXY, EIP1967_IMPLEMENTATION_SLOT)] = encode_address(
            IMPLEMENTATION_ADDRESS
        )
        chain.calls[(IMPLEMENTATION_ADDRESS, PROXIABLE_UUID)] = encode_uint(1)
        chain.calls[(PROXY, OWNER)] = encode_address(ADMIN_ADDRESS)

        receipt = check(chain)

        self.assertEqual(receipt.code.proxy_kind, "uups")
        self.assertIsNone(receipt.control.admin)
        self.assertEqual(receipt.control.path, [ADMIN_ADDRESS])
        self.assertEqual(receipt.control.controller, ADMIN_ADDRESS)

    def test_uups_owner_is_checked_behind_a_transparent_admin(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6009"
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)
        chain.calls[(IMPLEMENTATION_ADDRESS, PROXIABLE_UUID)] = encode_uint(1)
        chain.calls[(PROXY, OWNER)] = encode_address(OWNER_ADDRESS)

        receipt = check(chain)

        self.assertEqual(receipt.code.proxy_kind, "eip1967")
        self.assertEqual(receipt.control.kind, "timelock")
        self.assertEqual(receipt.control.controller, TIMELOCK_ADDRESS)
        self.assertEqual(receipt.control.pending, OWNER_ADDRESS)
        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, RED_SENTENCE)

    def test_transparent_proxy_with_uups_impl_and_no_owner_is_red(self):
        chain = FakeChain(unknown_selectors_return_empty=True)
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6009"
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)
        chain.calls[(IMPLEMENTATION_ADDRESS, PROXIABLE_UUID)] = encode_uint(1)

        receipt = check(chain)

        self.assertEqual(receipt.control.kind, "timelock")
        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, UNKNOWN_SENTENCE)
        self.assertEqual(receipt.control.decided_by, PROXY)

    def test_proxy_without_a_controller_is_unknown(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6007"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6008"
        chain.storage[(PROXY, EIP1967_IMPLEMENTATION_SLOT)] = encode_address(
            IMPLEMENTATION_ADDRESS
        )

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, UNKNOWN_SENTENCE)
        self.assertEqual(receipt.control.kind, "unknown")
        self.assertIsNone(receipt.control.controller)

    def test_unknown_final_controller_stays_red_after_a_timelock(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6007"
        chain.code[SAFE_ADDRESS] = "0x6008"
        chain.calls[(TIMELOCK_ADDRESS, OWNER)] = encode_address(SAFE_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, UNKNOWN_SENTENCE)
        self.assertEqual(receipt.control.kind, "unknown")
        self.assertEqual(receipt.control.controller, SAFE_ADDRESS)

    def test_implementation_proxy_control_can_make_answer_worse(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6009"
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6010"
        chain.code[SECOND_OWNER] = "0x6011"
        chain.storage[(IMPLEMENTATION_ADDRESS, EIP1967_IMPLEMENTATION_SLOT)] = (
            encode_address(SECOND_OWNER)
        )
        chain.storage[(IMPLEMENTATION_ADDRESS, EIP1967_ADMIN_SLOT)] = encode_address(
            OWNER_ADDRESS
        )

        receipt = check(chain)

        self.assertEqual(receipt.control.kind, "timelock")
        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, RED_SENTENCE)
        self.assertEqual(receipt.control.decided_by, IMPLEMENTATION_ADDRESS)

    def test_timelock_controller_behind_proxy_with_key_admin_is_red(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6009"
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)
        chain.storage[(TIMELOCK_ADDRESS, EIP1967_ADMIN_SLOT)] = encode_address(
            OWNER_ADDRESS
        )

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, RED_SENTENCE)
        self.assertEqual(receipt.control.decided_by, TIMELOCK_ADDRESS)

    def test_intermediate_hop_behind_proxy_with_key_admin_is_red(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)
        chain.code[ADMIN_ADDRESS] = "0x6009"
        chain.code[TIMELOCK_ADDRESS] = "0x6010"
        chain.calls[(ADMIN_ADDRESS, OWNER)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)
        chain.storage[(ADMIN_ADDRESS, EIP1967_ADMIN_SLOT)] = encode_address(
            OWNER_ADDRESS
        )

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, RED_SENTENCE)
        self.assertEqual(receipt.control.path, [ADMIN_ADDRESS, TIMELOCK_ADDRESS])
        self.assertEqual(receipt.control.decided_by, ADMIN_ADDRESS)

    def test_delegatecall_in_implementation_alone_does_not_worsen_answer(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6009"
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6000f400"

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "GREEN")

    def test_zeppelinos_proxy(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6008"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6009"
        chain.storage[(PROXY, ZEPPELINOS_IMPLEMENTATION_SLOT)] = encode_address(
            IMPLEMENTATION_ADDRESS
        )
        chain.storage[(PROXY, ZEPPELINOS_ADMIN_SLOT)] = encode_address(ADMIN_ADDRESS)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.code.proxy_kind, "zeppelinos")
        self.assertEqual(receipt.control.kind, "one_key")
        self.assertEqual(receipt.control.controller, ADMIN_ADDRESS)

    def test_compound_style_admin(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6009"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6010"
        chain.calls[(PROXY, ADMIN)] = encode_address(ADMIN_ADDRESS)
        chain.calls[(PROXY, IMPLEMENTATION)] = encode_address(IMPLEMENTATION_ADDRESS)
        chain.calls[(PROXY, PENDING_ADMIN)] = encode_address(OWNER_ADDRESS)

        receipt = check(chain)

        self.assertEqual(receipt.code.proxy_kind, "compound")
        self.assertEqual(receipt.code.implementation, IMPLEMENTATION_ADDRESS)
        self.assertEqual(receipt.control.admin, ADMIN_ADDRESS)

    def test_admin_without_implementation_or_delegatecall_is_not_a_proxy(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6009"
        chain.calls[(PROXY, ADMIN)] = encode_address(ADMIN_ADDRESS)

        receipt = check(chain)

        self.assertFalse(receipt.code.is_proxy)
        self.assertEqual(receipt.code.proxy_kind, "none")
        self.assertEqual(receipt.control.kind, "none")

    def test_admin_with_delegatecall_is_compound_without_implementation(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6000f400"
        chain.calls[(PROXY, ADMIN)] = encode_address(ADMIN_ADDRESS)

        receipt = check(chain)

        self.assertTrue(receipt.code.is_proxy)
        self.assertEqual(receipt.code.proxy_kind, "compound")
        self.assertIsNone(receipt.code.implementation)
        self.assertEqual(receipt.control.kind, "one_key")

    def test_compound_pending_admin_can_make_answer_worse(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6009"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6010"
        chain.code[TIMELOCK_ADDRESS] = "0x6011"
        chain.calls[(PROXY, ADMIN)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(PROXY, IMPLEMENTATION)] = encode_address(IMPLEMENTATION_ADDRESS)
        chain.calls[(PROXY, PENDING_ADMIN)] = encode_address(OWNER_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, PENDING_ADMIN_SENTENCE)
        self.assertEqual(receipt.control.kind, "timelock")
        self.assertEqual(receipt.control.pending, OWNER_ADDRESS)

    def test_ownable_two_step_pending_owner_can_make_answer_worse(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)
        chain.code[ADMIN_ADDRESS] = "0x6012"
        chain.code[TIMELOCK_ADDRESS] = "0x6013"
        chain.calls[(ADMIN_ADDRESS, OWNER)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(ADMIN_ADDRESS, PENDING_OWNER)] = encode_address(OWNER_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, PENDING_ADMIN_SENTENCE)
        self.assertEqual(receipt.control.pending, OWNER_ADDRESS)

    def test_pending_multisig_is_classified(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6009"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6010"
        chain.code[TIMELOCK_ADDRESS] = "0x6011"
        chain.calls[(PROXY, ADMIN)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(PROXY, IMPLEMENTATION)] = encode_address(IMPLEMENTATION_ADDRESS)
        chain.calls[(PROXY, PENDING_ADMIN)] = encode_address(SAFE_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)
        add_safe(self, chain)

        receipt = check(chain)

        self.assertEqual(receipt.control.pending, SAFE_ADDRESS)
        self.assertEqual(receipt.answer.color, "YELLOW")

    def test_pending_timelock_is_classified(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6009"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6010"
        chain.code[TIMELOCK_ADDRESS] = "0x6011"
        chain.code[SAFE_ADDRESS] = "0x6012"
        chain.calls[(PROXY, ADMIN)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(PROXY, IMPLEMENTATION)] = encode_address(IMPLEMENTATION_ADDRESS)
        chain.calls[(PROXY, PENDING_ADMIN)] = encode_address(SAFE_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)
        chain.calls[(SAFE_ADDRESS, GET_MIN_DELAY)] = encode_uint(12 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.control.pending, SAFE_ADDRESS)
        self.assertEqual(receipt.answer.color, "YELLOW")

    def test_pending_unknown_contract_is_classified(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6009"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6010"
        chain.code[TIMELOCK_ADDRESS] = "0x6011"
        chain.code[SAFE_ADDRESS] = "0x6012"
        chain.calls[(PROXY, ADMIN)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(PROXY, IMPLEMENTATION)] = encode_address(IMPLEMENTATION_ADDRESS)
        chain.calls[(PROXY, PENDING_ADMIN)] = encode_address(SAFE_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.control.pending, SAFE_ADDRESS)
        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, UNKNOWN_SENTENCE)

    def test_uups_pending_owner_can_make_answer_worse(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6007"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6008"
        chain.code[TIMELOCK_ADDRESS] = "0x6009"
        chain.storage[(PROXY, EIP1967_IMPLEMENTATION_SLOT)] = encode_address(
            IMPLEMENTATION_ADDRESS
        )
        chain.calls[(IMPLEMENTATION_ADDRESS, PROXIABLE_UUID)] = encode_uint(1)
        chain.calls[(PROXY, OWNER)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(PROXY, PENDING_OWNER)] = encode_address(OWNER_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.control.pending, OWNER_ADDRESS)
        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, PENDING_ADMIN_SENTENCE)

    def test_beacon_pending_owner_can_make_answer_worse(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6005"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6006"
        chain.code[TIMELOCK_ADDRESS] = "0x6007"
        chain.storage[(PROXY, EIP1967_BEACON_SLOT)] = encode_address(BEACON_ADDRESS)
        chain.calls[(BEACON_ADDRESS, IMPLEMENTATION)] = encode_address(
            IMPLEMENTATION_ADDRESS
        )
        chain.calls[(BEACON_ADDRESS, OWNER)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(BEACON_ADDRESS, PENDING_OWNER)] = encode_address(OWNER_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.control.pending, OWNER_ADDRESS)
        self.assertEqual(receipt.answer.color, "RED")

    def test_pending_owner_node_error_makes_run_gray(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6009"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6010"
        chain.code[TIMELOCK_ADDRESS] = "0x6011"
        chain.calls[(PROXY, ADMIN)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(PROXY, IMPLEMENTATION)] = encode_address(IMPLEMENTATION_ADDRESS)
        chain.calls[(PROXY, PENDING_ADMIN)] = encode_address(OWNER_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)
        chain.call_errors[(TIMELOCK_ADDRESS, PENDING_OWNER)] = (
            -32000,
            "missing trie node",
        )

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "GRAY")

    def test_pending_owner_revert_keeps_pending_key_red(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6009"
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6010"
        chain.code[TIMELOCK_ADDRESS] = "0x6011"
        chain.calls[(PROXY, ADMIN)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(PROXY, IMPLEMENTATION)] = encode_address(IMPLEMENTATION_ADDRESS)
        chain.calls[(PROXY, PENDING_ADMIN)] = encode_address(OWNER_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)
        chain.call_errors[(TIMELOCK_ADDRESS, PENDING_OWNER)] = (
            3,
            "execution reverted",
        )

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.control.pending, OWNER_ADDRESS)
        self.assertEqual(receipt.answer.sentence, PENDING_ADMIN_SENTENCE)

    def test_nethermind_vm_execution_error_reads_as_revert(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)
        chain.call_errors[(ADMIN_ADDRESS, PENDING_OWNER)] = (
            -32015,
            "VM execution error.",
        )

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.control.kind, "one_key")

    def test_owner_word_with_dirty_upper_bytes_is_unknown(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)
        chain.code[ADMIN_ADDRESS] = "0x6012"
        chain.code[TIMELOCK_ADDRESS] = "0x6013"
        chain.calls[(ADMIN_ADDRESS, OWNER)] = (
            "0x" + ("ff" * 12) + TIMELOCK_ADDRESS[2:]
        )
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.control.kind, "unknown")
        self.assertEqual(receipt.control.controller, ADMIN_ADDRESS)

    def test_minimal_proxy_has_no_upgrade_path(self):
        chain = FakeChain()
        chain.code[PROXY] = (
            "0x" + MINIMAL_PREFIX + IMPLEMENTATION_ADDRESS[2:] + MINIMAL_SUFFIX
        )
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6011"

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "GREEN")
        self.assertEqual(receipt.code.proxy_kind, "minimal")
        self.assertEqual(receipt.code.implementation, IMPLEMENTATION_ADDRESS)
        self.assertEqual(receipt.control.kind, "none")

    def test_minimal_clone_implementation_delegatecall_is_unrecognized(self):
        chain = FakeChain()
        chain.code[PROXY] = (
            "0x" + MINIMAL_PREFIX + IMPLEMENTATION_ADDRESS[2:] + MINIMAL_SUFFIX
        )
        chain.code[IMPLEMENTATION_ADDRESS] = "0x6000f400"

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.code.proxy_kind, "unrecognized")
        self.assertEqual(receipt.code.implementation, IMPLEMENTATION_ADDRESS)
        self.assertEqual(receipt.control.kind, "unknown")

    def test_unrecognized_delegate_proxy_is_unknown(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6000f400"

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.code.proxy_kind, "unrecognized")
        self.assertEqual(receipt.control.kind, "unknown")
        self.assertIsNone(receipt.control.controller)
        self.assertEqual(receipt.answer.sentence, UNRECOGNIZED_SENTENCE)

    def test_delegate_opcode_inside_push_data_is_not_a_proxy(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x60f400"

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "GREEN")
        self.assertEqual(receipt.code.proxy_kind, "none")
        self.assertEqual(receipt.control.kind, "none")

    def test_real_cbor_metadata_is_stripped_before_delegatecall_scan(self):
        chain = FakeChain()
        metadata = (
            "a264697066735822"
            + "f4"
            + ("00" * 33)
            + "64736f6c6343000817"
        )
        chain.code[PROXY] = "0x6000fe" + metadata_trailer(metadata)

        receipt = check(chain)

        self.assertEqual(receipt.code.proxy_kind, "none")
        self.assertEqual(receipt.control.kind, "none")

    def test_fallthrough_into_valid_metadata_trailer_is_unrecognized(self):
        chain = FakeChain()
        metadata = solc_metadata_with_96_byte_value()
        chain.code[PROXY] = "0x600060006000" + metadata_trailer(metadata)

        receipt = check(chain)

        self.assertEqual(receipt.code.proxy_kind, "unrecognized")
        self.assertEqual(receipt.answer.sentence, UNRECOGNIZED_SENTENCE)

    def test_metadata_start_inside_push_data_is_not_stripped(self):
        chain = FakeChain()
        metadata = solc_metadata_with_96_byte_value()
        chain.code[PROXY] = "0x60" + metadata_trailer(metadata)

        receipt = check(chain)

        self.assertEqual(receipt.code.proxy_kind, "unrecognized")
        self.assertEqual(receipt.answer.sentence, UNRECOGNIZED_SENTENCE)

    def test_terminal_code_before_real_metadata_is_stripped(self):
        chain = FakeChain(unknown_selectors_return_empty=True)
        metadata = (
            "a264697066735822"
            + "f4"
            + ("00" * 33)
            + "64736f6c6343000817"
        )
        chain.code[PROXY] = "0x6000fe" + metadata_trailer(metadata)

        receipt = check(chain)

        self.assertEqual(receipt.code.proxy_kind, "none")
        self.assertEqual(receipt.control.kind, "none")

    def test_delegate_opcode_before_real_metadata_is_unrecognized(self):
        chain = FakeChain()
        metadata = "a164736f6c6343000817"
        chain.code[PROXY] = "0xf4" + metadata + format(len(bytes.fromhex(metadata)), "04x")

        receipt = check(chain)

        self.assertEqual(receipt.code.proxy_kind, "unrecognized")
        self.assertEqual(receipt.control.kind, "unknown")

    def test_forged_metadata_trailer_does_not_hide_delegatecall(self):
        chain = FakeChain()
        fake_metadata = "a25bf4"
        chain.code[PROXY] = (
            "0x600b56" + ("00" * 8) + fake_metadata + format(3, "04x")
        )

        receipt = check(chain)

        self.assertEqual(receipt.code.proxy_kind, "unrecognized")
        self.assertEqual(receipt.answer.sentence, UNRECOGNIZED_SENTENCE)

    def test_well_formed_metadata_with_jumpdest_is_not_stripped(self):
        chain = FakeChain()
        metadata = (
            "a264697066735822"
            + "5bf4"
            + ("00" * 32)
            + "64736f6c6343000817"
        )
        chain.code[PROXY] = "0x6000" + metadata + format(
            len(bytes.fromhex(metadata)), "04x"
        )

        receipt = check(chain)

        self.assertEqual(receipt.code.proxy_kind, "unrecognized")
        self.assertEqual(receipt.answer.sentence, UNRECOGNIZED_SENTENCE)

    def test_vyper_array_metadata_is_not_stripped(self):
        chain = FakeChain()
        metadata = "8141f4"
        chain.code[PROXY] = "0x6000" + metadata + format(
            len(bytes.fromhex(metadata)), "04x"
        )

        receipt = check(chain)

        self.assertEqual(receipt.code.proxy_kind, "unrecognized")

    def test_experimental_true_metadata_is_stripped(self):
        chain = FakeChain()
        metadata = "a16c6578706572696d656e74616cf5"
        chain.code[PROXY] = "0x6000fe" + metadata_trailer(metadata)

        receipt = check(chain)

        self.assertEqual(receipt.code.proxy_kind, "none")
        self.assertEqual(receipt.control.kind, "none")

    def test_optional_role_count_is_reported(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)
        chain.calls[(ADMIN_ADDRESS, ROLE_MEMBER_COUNT + ("0" * 64))] = encode_uint(4)

        result = run_check(PROXY, rpc_for(chain), "ethereum")

        self.assertEqual(result.role_member_count, 4)

    def test_short_timelock_is_yellow_and_uses_first_answer(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6012"
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(12 * 60 * 60)
        chain.calls[(TIMELOCK_ADDRESS, DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "YELLOW")
        self.assertEqual(receipt.control.delay_seconds, 12 * 60 * 60)
        self.assertEqual(
            receipt.answer.sentence,
            "Partly. Any change must wait 12 hours in public, which is less than one day.",
        )

    def test_delay_longer_than_ten_years_is_unknown(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6012"
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(315360001)

        receipt = check(chain)

        self.assertEqual(receipt.control.kind, "unknown")
        self.assertEqual(receipt.answer.color, "RED")

    def test_fallback_answering_every_delay_getter_is_unknown(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6012"
        for selector in (GET_MIN_DELAY, DELAY, GET_DELAY, MINIMUM_DELAY):
            chain.calls[(TIMELOCK_ADDRESS, selector)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.control.kind, "unknown")
        self.assertEqual(receipt.answer.color, "RED")

    def test_zero_delay_timelock_is_red(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6012"
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(0)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.answer.sentence, ZERO_DELAY_SENTENCE)
        self.assertEqual(receipt.control.delay_seconds, 0)
        self.assertEqual(_fix_line(receipt), ZERO_DELAY_FIX)

    def test_eip7702_delegated_eoa_is_one_key(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)
        chain.code[ADMIN_ADDRESS] = "0xef0100" + ("99" * 20)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.control.kind, "one_key")
        self.assertEqual(receipt.answer.sentence, RED_SENTENCE)

    def test_eip7702_subject_is_red(self):
        delegates = (
            "99" * 20,
            ("99" * 7) + "f4" + ("99" * 12),
        )
        for delegate in delegates:
            with self.subTest(delegate=delegate):
                chain = FakeChain()
                chain.code[PROXY] = "0xef0100" + delegate

                receipt = check(chain)

                self.assertFalse(receipt.code.is_proxy)
                self.assertEqual(receipt.code.proxy_kind, "delegated")
                self.assertEqual(receipt.control.kind, "one_key")
                self.assertEqual(receipt.control.path, [PROXY])
                self.assertEqual(receipt.answer.color, "RED")

    def test_delegated_key_on_control_path_stops_the_walk(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)
        chain.code[ADMIN_ADDRESS] = "0xef0100" + ("99" * 20)
        chain.code[TIMELOCK_ADDRESS] = "0x6012"
        chain.calls[(ADMIN_ADDRESS, OWNER)] = encode_address(TIMELOCK_ADDRESS)
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.control.kind, "one_key")
        self.assertEqual(receipt.control.path, [ADMIN_ADDRESS])

    def test_owner_loop_is_unknown(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)
        chain.code[ADMIN_ADDRESS] = "0x6012"
        chain.code[OWNER_ADDRESS] = "0x6013"
        chain.calls[(ADMIN_ADDRESS, OWNER)] = encode_address(OWNER_ADDRESS)
        chain.calls[(OWNER_ADDRESS, OWNER)] = encode_address(ADMIN_ADDRESS)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.control.kind, "unknown")
        self.assertEqual(receipt.control.path, [ADMIN_ADDRESS, OWNER_ADDRESS])

    def test_six_hop_limit_with_another_owner_is_unknown(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)
        hops = [
            ADMIN_ADDRESS,
            OWNER_ADDRESS,
            SAFE_ADDRESS,
            TIMELOCK_ADDRESS,
            BEACON_ADDRESS,
            SECOND_OWNER,
        ]
        for current, following in zip(hops, hops[1:]):
            chain.code[current] = "0x6012"
            chain.calls[(current, OWNER)] = encode_address(following)
        chain.code[hops[-1]] = "0x6013"
        chain.calls[(hops[-1], OWNER)] = encode_address(IMPLEMENTATION_ADDRESS)
        chain.calls[(hops[-1], DELAY)] = encode_uint(48 * 60 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "RED")
        self.assertEqual(receipt.control.kind, "unknown")
        self.assertEqual(receipt.control.path, hops)

    def test_timelock_under_one_hour_uses_plain_duration(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, TIMELOCK_ADDRESS)
        chain.code[TIMELOCK_ADDRESS] = "0x6012"
        chain.calls[(TIMELOCK_ADDRESS, GET_MIN_DELAY)] = encode_uint(59 * 60)

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "YELLOW")
        self.assertEqual(
            receipt.answer.sentence,
            "Partly. Any change must wait less than one hour in public, "
            "which is less than one day.",
        )

    def test_dead_rpc_is_gray(self):
        def dead_transport(payload):
            raise urllib.error.URLError("offline")

        result = run_check(PROXY, Rpc("https://rpc.test", transport=dead_transport), "ethereum")

        self.assertEqual(result.receipt.answer.color, "GRAY")
        self.assertEqual(result.receipt.answer.sentence, GRAY_SENTENCE)
        self.assertEqual(result.receipt.read_at.block, 0)
        result.receipt.validate()

    def test_receipt_id_ignores_chain_label(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6004"

        named = run_check(PROXY, rpc_for(chain), "ethereum").receipt
        custom = run_check(PROXY, rpc_for(chain), "custom").receipt

        self.assertEqual(named.subject.chain_id, custom.subject.chain_id)
        self.assertNotEqual(named.subject.chain, custom.subject.chain)
        self.assertEqual(named.receipt_id(), custom.receipt_id())

    def test_receipt_validation_error_becomes_gray(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)

        with mock.patch.object(
            Receipt, "validate", side_effect=[ValueError("bad chain facts"), None]
        ):
            result = run_check(PROXY, rpc_for(chain), "ethereum")

        self.assertEqual(result.receipt.answer.color, "GRAY")

    def test_every_state_read_uses_the_first_block_number(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)

        check(chain)

        self.assertEqual(chain.payloads[0]["method"], "eth_blockNumber")
        state_methods = {"eth_getCode", "eth_getStorageAt", "eth_call"}
        state_reads = [
            payload for payload in chain.payloads if payload["method"] in state_methods
        ]
        self.assertTrue(state_reads)
        self.assertTrue(
            all(payload["params"][-1] == hex(chain.block) for payload in state_reads)
        )

    def test_malformed_required_storage_is_gray(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6000"
        chain.storage[(PROXY, EIP1967_IMPLEMENTATION_SLOT)] = "0x01"

        receipt = check(chain)

        self.assertEqual(receipt.answer.color, "GRAY")

    def test_verified_implementation_source(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)
        seen_urls = []

        def explorer(url):
            seen_urls.append(url)
            return {"result": [{"SourceCode": "contract Example {}"}]}

        result = run_check(
            PROXY,
            rpc_for(chain),
            "ethereum",
            chain_config={
                "chain_id": 1,
                "explorer_api": "https://explorer.test/api",
            },
            explorer_transport=explorer,
        )

        self.assertEqual(result.receipt.code.verified, "yes")
        self.assertIn(IMPLEMENTATION_ADDRESS, seen_urls[0])

    def test_explorer_failure_is_unknown(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)

        def broken_explorer(url):
            raise RuntimeError("offline")

        result = run_check(
            PROXY,
            rpc_for(chain),
            "ethereum",
            chain_config={
                "chain_id": 1,
                "explorer_api": "https://explorer.test/api",
            },
            explorer_transport=broken_explorer,
        )

        self.assertEqual(result.receipt.code.verified, "unknown")

    def test_explorer_status_zero_is_unknown(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)

        result = run_check(
            PROXY,
            rpc_for(chain),
            "ethereum",
            chain_config={
                "chain_id": 1,
                "explorer_api": "https://explorer.test/api",
            },
            explorer_transport=lambda url: {"status": "0", "result": []},
        )

        self.assertEqual(result.receipt.code.verified, "unknown")

    def test_explorer_http_429_is_unknown(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)
        error = urllib.error.HTTPError(
            "https://explorer.test", 429, "rate limited", None, io.BytesIO()
        )

        def rate_limited(url):
            raise error

        result = run_check(
            PROXY,
            rpc_for(chain),
            "ethereum",
            chain_config={
                "chain_id": 1,
                "explorer_api": "https://explorer.test/api",
            },
            explorer_transport=rate_limited,
        )
        error.close()

        self.assertEqual(result.receipt.code.verified, "unknown")

    def test_rpc_rejects_non_read_method(self):
        rpc = rpc_for(FakeChain())
        with self.assertRaisesRegex(RpcError, "read-only"):
            rpc.call("eth_sendTransaction", [])

    def test_rpc_rejects_malformed_block_number(self):
        def malformed_number(payload):
            return {"jsonrpc": "2.0", "id": payload["id"], "result": "-0x1"}

        rpc = Rpc("https://rpc.test", transport=malformed_number)
        with self.assertRaisesRegex(RpcError, "unreadable number"):
            rpc.block_number()

    def test_rpc_error_keeps_node_code_and_message(self):
        def node_error(payload):
            return {
                "jsonrpc": "2.0",
                "id": payload["id"],
                "error": {
                    "code": -32000,
                    "message": "missing trie node",
                    "data": "details",
                },
            }

        with self.assertRaises(RpcError) as raised:
            Rpc("https://rpc.test", transport=node_error).chain_id()

        self.assertEqual(raised.exception.code, -32000)
        self.assertEqual(raised.exception.message, "missing trie node")
        self.assertEqual(raised.exception.data, "details")

    def test_rpc_maps_http_error_and_timeout(self):
        failures = (
            urllib.error.HTTPError(
                "https://rpc.test", 503, "unavailable", None, None
            ),
            socket.timeout("timed out"),
        )
        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                with mock.patch(
                    "openwatch.rpc.urllib.request.urlopen", side_effect=failure
                ):
                    with self.assertRaisesRegex(RpcError, "Could not read the chain"):
                        Rpc("https://rpc.test").chain_id()

    def test_rpc_maps_http_client_exceptions(self):
        incomplete = http.client.IncompleteRead(b"", 1)
        with mock.patch(
            "openwatch.rpc.urllib.request.urlopen", side_effect=incomplete
        ):
            with self.assertRaisesRegex(RpcError, "Could not read the chain"):
                Rpc("https://rpc.test").chain_id()

        response = mock.MagicMock()
        response.__enter__.return_value.read.side_effect = http.client.IncompleteRead(
            b"", 1
        )
        with mock.patch(
            "openwatch.rpc.urllib.request.urlopen", return_value=response
        ):
            with self.assertRaisesRegex(RpcError, "Could not read the chain"):
                Rpc("https://rpc.test").chain_id()

    def test_rpc_rejects_response_larger_than_four_mib(self):
        rpc_response = mock.MagicMock()
        rpc_response.__enter__.return_value.read.return_value = b"x" * (
            MAX_RESPONSE_BYTES + 1
        )
        with mock.patch(
            "openwatch.rpc.urllib.request.urlopen", return_value=rpc_response
        ):
            with self.assertRaisesRegex(RpcError, "too much data"):
                Rpc("https://rpc.test").chain_id()

    def test_http_transports_send_openwatch_user_agent(self):
        explorer_response = mock.MagicMock()
        explorer_response.__enter__.return_value.read.return_value = b'{"result":[]}'
        with mock.patch(
            "openwatch.check_keys.urllib.request.urlopen",
            return_value=explorer_response,
        ) as explorer_open:
            _default_explorer_transport("https://explorer.test/api")

        explorer_request = explorer_open.call_args.args[0]
        self.assertEqual(
            explorer_request.get_header("User-agent"), f"openwatch/{__version__}"
        )
        self.assertEqual(explorer_request.get_header("Accept"), "application/json")

        rpc_response = mock.MagicMock()
        rpc_response.__enter__.return_value.read.return_value = (
            b'{"jsonrpc":"2.0","id":1,"result":"0x1"}'
        )
        with mock.patch(
            "openwatch.rpc.urllib.request.urlopen", return_value=rpc_response
        ) as rpc_open:
            self.assertEqual(Rpc("https://rpc.test").chain_id(), 1)

        rpc_request = rpc_open.call_args.args[0]
        self.assertEqual(rpc_request.get_header("User-agent"), f"openwatch/{__version__}")

    def test_cli_refuses_rpc_for_a_different_named_network(self):
        chain = FakeChain()
        chain.chain_id = 14
        stdout = io.StringIO()
        stderr = io.StringIO()

        with tempfile.TemporaryDirectory() as directory:
            receipt_path = os.path.join(directory, "receipt.json")
            with mock.patch("openwatch.check_keys.Rpc", return_value=rpc_for(chain)):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    exit_code = main(
                        [
                            PROXY,
                            "--chain",
                            "ethereum",
                            "--rpc",
                            "https://rpc.test",
                            "--receipt",
                            receipt_path,
                        ]
                    )
            self.assertFalse(os.path.exists(receipt_path))

        self.assertEqual(exit_code, 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue(),
            "The RPC answered for network 14, but --chain ethereum is network 1. "
            "Check the --rpc URL.\n",
        )

    def test_cli_malformed_rpc_url_exits_two(self):
        for rpc_url in ("http://[abc", "http://host:abc/", "http://host name/"):
            with self.subTest(rpc_url=rpc_url):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as raised:
                        main([PROXY, "--rpc", rpc_url])

                self.assertEqual(raised.exception.code, 2)
                self.assertIn("the RPC URL could not be parsed", stderr.getvalue())

    def test_cli_chain_id_failure_is_gray_at_once(self):
        chain = FakeChain()

        def transport(payload):
            if payload["method"] == "eth_chainId":
                return {
                    "jsonrpc": "2.0",
                    "id": payload["id"],
                    "error": {"code": -32000, "message": "offline"},
                }
            return chain.transport(payload)

        stdout = io.StringIO()
        stderr = io.StringIO()
        rpc = Rpc("https://rpc.test", transport=transport)
        with mock.patch("openwatch.check_keys.Rpc", return_value=rpc):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                exit_code = main([PROXY, "--rpc", "https://rpc.test"])

        self.assertEqual(exit_code, 2)
        self.assertEqual(stdout.getvalue(), GRAY_SENTENCE + "\n")
        self.assertEqual(stderr.getvalue(), "")

    def test_cli_custom_without_a_network_number_cannot_save_a_receipt(self):
        chain = FakeChain()
        for number in (0, None):
            chain.chain_id = number
            chain.failed_read = ("eth_chainId", []) if number is None else None
            with tempfile.TemporaryDirectory() as directory:
                path = os.path.join(directory, "custom.json")
                stdout, stderr = io.StringIO(), io.StringIO()
                with mock.patch("openwatch.check_keys.Rpc", return_value=rpc_for(chain)):
                    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        code = main([PROXY, "--rpc", "https://rpc.test", "--json", "--receipt", path])
                self.assertEqual(code, 2)
                self.assertFalse(os.path.exists(path))
                self.assertEqual(stdout.getvalue(), "")
                self.assertTrue(stderr.getvalue())

    def test_cli_first_rpc_failure_writes_gray_json_and_receipt(self):
        def transport(payload):
            return {
                "jsonrpc": "2.0",
                "id": payload["id"],
                "error": {"code": -32000, "message": "offline"},
            }

        stdout = io.StringIO()
        stderr = io.StringIO()
        rpc = Rpc("https://rpc.test", transport=transport)
        with tempfile.TemporaryDirectory() as directory:
            receipt_path = os.path.join(directory, "receipt.json")
            with mock.patch("openwatch.check_keys.Rpc", return_value=rpc):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    exit_code = main(
                        [
                            PROXY,
                            "--chain",
                            "ethereum",
                            "--rpc",
                            "https://rpc.test",
                            "--json",
                            "--receipt",
                            receipt_path,
                        ]
                    )
            with open(receipt_path, encoding="utf-8") as handle:
                saved = json.load(handle)

        printed = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, 2)
        self.assertEqual(printed, saved)
        self.assertEqual(printed["answer"]["color"], "GRAY")
        self.assertEqual(stderr.getvalue(), "")

    def test_cli_no_code_writes_no_receipt(self):
        chain = FakeChain()
        stdout = io.StringIO()
        stderr = io.StringIO()

        with tempfile.TemporaryDirectory() as directory:
            receipt_path = os.path.join(directory, "receipt.json")
            with mock.patch("openwatch.check_keys.Rpc", return_value=rpc_for(chain)):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    exit_code = main(
                        [
                            PROXY,
                            "--chain",
                            "ethereum",
                            "--rpc",
                            "https://rpc.test",
                            "--receipt",
                            receipt_path,
                        ]
                    )
            self.assertFalse(os.path.exists(receipt_path))

        self.assertEqual(exit_code, 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue(),
            "There is no contract code at this address on ethereum. "
            "Check the address and the network.\n",
        )

    def test_cli_writes_a_valid_receipt_with_requested_kind(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6004"
        stdout = io.StringIO()
        stderr = io.StringIO()

        with tempfile.TemporaryDirectory() as directory:
            receipt_path = os.path.join(directory, "receipt.json")
            with mock.patch("openwatch.check_keys.Rpc", return_value=rpc_for(chain)):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    exit_code = main(
                        [
                            PROXY,
                            "--rpc",
                            "https://rpc.test",
                            "--receipt",
                            receipt_path,
                            "--kind",
                            "pre-change",
                        ]
                    )
            with open(receipt_path, encoding="utf-8") as handle:
                receipt = Receipt.from_dict(json.load(handle))

        receipt.validate()
        self.assertEqual(exit_code, 0)
        self.assertEqual(receipt.kind, "pre-change")
        self.assertEqual(stderr.getvalue(), "")

    def test_json_cli_keeps_receipt_on_stdout_and_fix_on_stderr(self):
        chain = FakeChain()
        add_eip1967_proxy(chain, ADMIN_ADDRESS)
        chain.calls[(ADMIN_ADDRESS, ROLE_MEMBER_COUNT + ("0" * 64))] = encode_uint(4)
        stdout = io.StringIO()
        stderr = io.StringIO()

        with mock.patch("openwatch.check_keys.Rpc", return_value=rpc_for(chain)):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                exit_code = main([PROXY, "--rpc", "https://rpc.test", "--json"])

        output = json.loads(stdout.getvalue())
        restored = Receipt.from_dict(output)
        restored.validate()
        self.assertEqual(exit_code, 0)
        self.assertEqual(output["answer"]["color"], "RED")
        self.assertNotIn("role_member_count", output)
        self.assertEqual(stderr.getvalue().strip(), RED_FIX)

    def test_cli_no_explorer_skips_verified_source_lookup(self):
        chain = FakeChain()
        chain.code[PROXY] = "0x6004"
        stdout = io.StringIO()
        with mock.patch("openwatch.check_keys.Rpc", return_value=rpc_for(chain)):
            with mock.patch("openwatch.check_keys._verified_source") as verified_source:
                with contextlib.redirect_stdout(stdout):
                    exit_code = main(
                        [
                            PROXY,
                            "--chain",
                            "ethereum",
                            "--rpc",
                            "https://rpc.test",
                            "--no-explorer",
                            "--json",
                        ]
                    )

        self.assertEqual(exit_code, 0)
        self.assertEqual(json.loads(stdout.getvalue())["code"]["verified"], "unknown")
        verified_source.assert_not_called()


if __name__ == "__main__":
    unittest.main()


def _solc_metadata() -> bytes:
    cbor = (
        b"\xa2\x64ipfs\x58\x22" + b"\x12\x20" + b"\x11" * 32
        + b"\x64solc\x43\x00\x08\x14"
    )
    return cbor + len(cbor).to_bytes(2, "big")


class EmbeddedChildLengthTests(unittest.TestCase):
    """A factory whose child length is computed, as in a real BeaconProxy factory."""

    def build(self, separator: bytes) -> str:
        child = b"\x60\x00\xf4\x00" + _solc_metadata()  # PUSH1 0, DELEGATECALL, STOP
        outer_head_len = 1 + 3 + 2 + 1 + 1  # CALLDATASIZE, PUSH2, PUSH1, CODECOPY, STOP
        source = outer_head_len + len(separator)
        head = b"\x36\x61" + source.to_bytes(2, "big") + b"\x60\x00\x39\x00"
        return "0x" + (head + separator + child + b"\xfe" + _solc_metadata()).hex()

    def test_child_after_invalid_byte_is_not_the_factory_delegating(self):
        from openwatch.check_keys import _has_delegatecall
        self.assertFalse(_has_delegatecall(self.build(b"\xfe")))

    def test_without_the_compiler_layout_the_delegatecall_still_counts(self):
        from openwatch.check_keys import _has_delegatecall
        self.assertTrue(_has_delegatecall(self.build(b"\x5b")))
