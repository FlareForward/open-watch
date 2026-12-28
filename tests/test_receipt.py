import json
import unittest

from openwatch.chains import CHAINS
from openwatch.receipt import (
    CHAIN_IDS,
    Answer,
    Code,
    Control,
    ReadAt,
    Receipt,
    Subject,
    Tool,
)


ADDRESS = "0x1111111111111111111111111111111111111111"


def sample_receipt() -> Receipt:
    return Receipt(
        receipt_version=1,
        kind="check",
        tool=Tool(name="openwatch", version="0.1.0", check="check-1"),
        subject=Subject(chain="ethereum", chain_id=1, address=ADDRESS),
        read_at=ReadAt(
            utc="2026-12-10T12:00:00Z", block=123, rpc_host="rpc.test"
        ),
        code=Code(
            is_proxy=False,
            proxy_kind="none",
            implementation=None,
            implementation_code_sha256=None,
            proxy_code_sha256="a" * 64,
            verified="unknown",
        ),
        control=Control(
            admin=None,
            path=[],
            controller=None,
            pending=None,
            decided_by=None,
            kind="none",
            signers_required=None,
            signers_total=None,
            delay_seconds=None,
        ),
        answer=Answer(
            color="GREEN",
            sentence="No. This contract has no upgrade path. Its code cannot be replaced.",
        ),
        signature=None,
    )


class ReceiptTests(unittest.TestCase):
    def test_chain_numbers_match_the_network_table(self):
        self.assertEqual(CHAIN_IDS, {k: v["chain_id"] for k, v in CHAINS.items()})
        data = sample_receipt().to_dict()
        for chain, number in [*CHAIN_IDS.items(), ("custom", 123456)]:
            data["subject"].update(chain=chain, chain_id=number)
            Receipt.from_dict(data)
            data["subject"]["chain_id"] = 0 if chain == "custom" else number + 1
            with self.assertRaisesRegex(ValueError, "chain_id"):
                Receipt.from_dict(data)

        for chain, number in (("songbird", 14), ("custom", True), ("unsupported", 1)):
            data["subject"].update(chain=chain, chain_id=number)
            with self.assertRaisesRegex(ValueError, "chain_id"):
                Receipt.from_dict(data)

    def test_empty_signature_only_for_contract_approval(self):
        data = sample_receipt().to_dict()
        data["signature"] = {"scheme": "eip1271", "signer": ADDRESS, "value": "0x"}
        Receipt.from_dict(data)
        data["signature"]["scheme"] = "eip191"
        with self.assertRaises(ValueError):
            Receipt.from_dict(data)

    def test_round_trip(self):
        original = sample_receipt()
        restored = Receipt.from_dict(json.loads(original.to_json()))
        self.assertEqual(restored, original)
        self.assertEqual(restored.to_dict(), original.to_dict())

    def test_validate_rejects_missing_field(self):
        data = sample_receipt().to_dict()
        del data["control"]["kind"]
        with self.assertRaisesRegex(ValueError, "control.kind is missing"):
            Receipt.from_dict(data)

    def test_validate_rejects_wrong_type(self):
        data = sample_receipt().to_dict()
        data["subject"]["chain_id"] = "1"
        with self.assertRaisesRegex(ValueError, "chain_id"):
            Receipt.from_dict(data)

    def test_validate_rejects_mixed_case_address(self):
        data = sample_receipt().to_dict()
        data["subject"]["address"] = ADDRESS[:-1] + "A"
        with self.assertRaisesRegex(ValueError, "lowercase address"):
            Receipt.from_dict(data)

    def test_validate_rejects_full_rpc_url(self):
        data = sample_receipt().to_dict()
        data["read_at"]["rpc_host"] = "https://rpc.test/path"
        with self.assertRaisesRegex(ValueError, "only the host"):
            Receipt.from_dict(data)

    def test_validate_rejects_date_without_time(self):
        data = sample_receipt().to_dict()
        data["read_at"]["utc"] = "2026-12-10Z"
        with self.assertRaisesRegex(ValueError, "ISO 8601"):
            Receipt.from_dict(data)

    def test_validate_rejects_path_that_does_not_end_at_controller(self):
        data = sample_receipt().to_dict()
        data["control"]["path"] = [ADDRESS]
        with self.assertRaisesRegex(ValueError, "end at the controller"):
            Receipt.from_dict(data)

    def test_validate_rejects_malformed_pending_address(self):
        data = sample_receipt().to_dict()
        data["control"]["pending"] = "0x1234"
        with self.assertRaisesRegex(ValueError, "control.pending"):
            Receipt.from_dict(data)

    def test_receipt_id_is_stable_across_key_order(self):
        original = sample_receipt()
        data = original.to_dict()
        reordered = {
            key: dict(reversed(list(value.items()))) if isinstance(value, dict) else value
            for key, value in reversed(list(data.items()))
        }
        restored = Receipt.from_dict(reordered)
        self.assertEqual(restored.receipt_id(), original.receipt_id())

    def test_gray_receipt_allows_null_proxy_hash(self):
        data = sample_receipt().to_dict()
        data["read_at"]["block"] = 0
        data["code"]["proxy_code_sha256"] = None
        data["control"]["kind"] = "unknown"
        data["answer"]["color"] = "GRAY"
        data["answer"]["sentence"] = (
            "Could not read the chain right now. Blindness is not all-clear."
        )

        Receipt.from_dict(data).validate()

    def test_non_gray_receipt_rejects_null_proxy_hash(self):
        data = sample_receipt().to_dict()
        data["code"]["proxy_code_sha256"] = None
        with self.assertRaisesRegex(ValueError, "may be null only for GRAY"):
            Receipt.from_dict(data)

    def test_receipt_id_ignores_verified_source(self):
        first = sample_receipt()
        data = first.to_dict()
        data["code"]["verified"] = "yes"
        second = Receipt.from_dict(data)

        self.assertEqual(first.receipt_id(), second.receipt_id())

    def test_receipt_id_ignores_chain_label(self):
        first = sample_receipt()
        data = first.to_dict()
        data["subject"]["chain"] = "custom"
        second = Receipt.from_dict(data)

        self.assertEqual(first.receipt_id(), second.receipt_id())

    def test_validate_rejects_non_proxy_with_proxy_kind(self):
        data = sample_receipt().to_dict()
        data["code"]["proxy_kind"] = "eip1967"
        with self.assertRaisesRegex(ValueError, "must be none"):
            Receipt.from_dict(data)

    def test_validate_rejects_implementation_without_hash(self):
        data = sample_receipt().to_dict()
        data["code"]["is_proxy"] = True
        data["code"]["proxy_kind"] = "eip1967"
        data["code"]["implementation"] = ADDRESS
        with self.assertRaisesRegex(ValueError, "requires implementation_code_sha256"):
            Receipt.from_dict(data)

    def test_validate_rejects_signers_for_non_multisig(self):
        data = sample_receipt().to_dict()
        data["control"]["signers_required"] = 1
        data["control"]["signers_total"] = 1
        with self.assertRaisesRegex(ValueError, "only allowed for multisig"):
            Receipt.from_dict(data)

    def test_validate_rejects_missing_or_zero_multisig_counts(self):
        data = sample_receipt().to_dict()
        data["control"]["kind"] = "multisig"
        data["control"]["signers_required"] = 0
        data["control"]["signers_total"] = None
        with self.assertRaisesRegex(ValueError, "valid signer counts"):
            Receipt.from_dict(data)

    def test_validate_rejects_multisig_threshold_above_total(self):
        data = sample_receipt().to_dict()
        data["control"]["kind"] = "multisig"
        data["control"]["signers_required"] = 3
        data["control"]["signers_total"] = 2
        with self.assertRaisesRegex(ValueError, "valid signer counts"):
            Receipt.from_dict(data)

    def test_validate_rejects_none_control_with_delay(self):
        data = sample_receipt().to_dict()
        data["control"]["delay_seconds"] = 1
        with self.assertRaisesRegex(ValueError, "kind none requires"):
            Receipt.from_dict(data)

    def test_validate_rejects_green_one_key(self):
        data = sample_receipt().to_dict()
        data["code"]["is_proxy"] = True
        data["code"]["proxy_kind"] = "eip1967"
        data["control"]["kind"] = "one_key"
        data["control"]["path"] = [ADDRESS]
        data["control"]["controller"] = ADDRESS
        with self.assertRaisesRegex(ValueError, "must have a RED"):
            Receipt.from_dict(data)

    def test_validate_rejects_zero_block_for_non_gray(self):
        data = sample_receipt().to_dict()
        data["read_at"]["block"] = 0
        with self.assertRaisesRegex(ValueError, "greater than zero unless GRAY"):
            Receipt.from_dict(data)

    def test_validate_rejects_malformed_signature_value(self):
        data = sample_receipt().to_dict()
        data["signature"] = {
            "scheme": "eip191",
            "signer": ADDRESS,
            "value": "0x1234",
        }
        with self.assertRaisesRegex(ValueError, "130 hexadecimal"):
            Receipt.from_dict(data)

    def test_validate_rejects_green_unknown_control(self):
        for color in ("GREEN", "YELLOW"):
            with self.subTest(color=color):
                data = sample_receipt().to_dict()
                data["control"]["kind"] = "unknown"
                data["answer"]["color"] = color
                data["answer"]["sentence"] = "Unclassified control."
                with self.assertRaisesRegex(ValueError, "unknown control"):
                    Receipt.from_dict(data)

    def test_validate_rejects_proxy_with_none_proxy_kind(self):
        data = sample_receipt().to_dict()
        data["code"]["is_proxy"] = True
        with self.assertRaisesRegex(ValueError, "cannot be none"):
            Receipt.from_dict(data)

    def test_validate_rejects_timelock_without_delay(self):
        data = sample_receipt().to_dict()
        data["control"]["kind"] = "timelock"
        with self.assertRaisesRegex(ValueError, "requires delay_seconds"):
            Receipt.from_dict(data)

    def test_validate_rejects_hash_without_implementation(self):
        data = sample_receipt().to_dict()
        data["code"]["implementation_code_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "requires an implementation"):
            Receipt.from_dict(data)

    def test_validate_rejects_gray_receipt_with_chain_facts(self):
        data = sample_receipt().to_dict()
        data["answer"]["color"] = "GRAY"
        data["answer"]["sentence"] = (
            "Could not read the chain right now. Blindness is not all-clear."
        )
        with self.assertRaisesRegex(ValueError, "A GRAY receipt requires"):
            Receipt.from_dict(data)

    def test_validate_rejects_green_multisig(self):
        data = sample_receipt().to_dict()
        data["code"]["is_proxy"] = True
        data["code"]["proxy_kind"] = "eip1967"
        data["control"]["path"] = [ADDRESS]
        data["control"]["controller"] = ADDRESS
        data["control"]["kind"] = "multisig"
        data["control"]["signers_required"] = 2
        data["control"]["signers_total"] = 3
        with self.assertRaisesRegex(ValueError, "multisig control cannot have a GREEN"):
            Receipt.from_dict(data)

    def test_validate_rejects_green_zero_delay_timelock(self):
        for color in ("GREEN", "YELLOW"):
            with self.subTest(color=color):
                data = sample_receipt().to_dict()
                data["code"]["is_proxy"] = True
                data["code"]["proxy_kind"] = "eip1967"
                data["control"]["path"] = [ADDRESS]
                data["control"]["controller"] = ADDRESS
                data["control"]["kind"] = "timelock"
                data["control"]["delay_seconds"] = 0
                data["answer"]["color"] = color
                data["answer"]["sentence"] = "Zero delay."
                with self.assertRaisesRegex(ValueError, "zero-delay timelock"):
                    Receipt.from_dict(data)

    def test_validate_rejects_one_key_without_path(self):
        data = sample_receipt().to_dict()
        data["control"]["kind"] = "one_key"
        with self.assertRaisesRegex(ValueError, "requires a path and a controller"):
            Receipt.from_dict(data)

    def test_validate_rejects_minimal_proxy_with_control(self):
        data = sample_receipt().to_dict()
        data["code"]["is_proxy"] = True
        data["code"]["proxy_kind"] = "minimal"
        data["control"]["kind"] = "unknown"
        data["answer"]["color"] = "RED"
        data["answer"]["sentence"] = (
            "Maybe. This contract can be replaced, and this tool could not tell who controls it."
        )
        with self.assertRaisesRegex(ValueError, "minimal proxy control"):
            Receipt.from_dict(data)

    def test_validate_rejects_none_proxy_kind_with_control(self):
        data = sample_receipt().to_dict()
        data["control"]["kind"] = "unknown"
        data["answer"]["color"] = "RED"
        data["answer"]["sentence"] = "Unclassified control."
        with self.assertRaisesRegex(ValueError, "non-proxy control"):
            Receipt.from_dict(data)

    def test_validate_rejects_admin_on_non_proxy(self):
        data = sample_receipt().to_dict()
        data["control"]["admin"] = ADDRESS
        with self.assertRaisesRegex(ValueError, "admin must be null"):
            Receipt.from_dict(data)

    def test_validate_rejects_pending_address_for_none_control(self):
        data = sample_receipt().to_dict()
        data["control"]["pending"] = ADDRESS
        with self.assertRaisesRegex(ValueError, "kind none requires"):
            Receipt.from_dict(data)

    def test_validate_rejects_sentence_color_mismatch(self):
        cases = (
            ("Yes. Unsafe.", "GREEN", "RED"),
            ("Maybe. Unknown.", "YELLOW", "RED"),
            ("No. Safe.", "RED", "GREEN"),
            ("Partly. Delayed.", "RED", "YELLOW"),
        )
        for sentence, color, expected in cases:
            with self.subTest(sentence=sentence, color=color):
                data = sample_receipt().to_dict()
                data["answer"]["sentence"] = sentence
                data["answer"]["color"] = color
                with self.assertRaisesRegex(ValueError, f"must be {expected}"):
                    Receipt.from_dict(data)

    def test_validate_rejects_zero_chain_id_for_non_gray(self):
        data = sample_receipt().to_dict()
        data["subject"]["chain_id"] = 0
        with self.assertRaisesRegex(ValueError, "positive integer"):
            Receipt.from_dict(data)

    def test_validate_a_wait_never_turns_control_green(self):
        for kind in ("unknown", "one_key", "multisig"):
            with self.subTest(kind=kind):
                data = sample_receipt().to_dict()
                data["control"]["kind"] = kind
                data["control"]["delay_seconds"] = 1
                if kind == "one_key":
                    data["control"]["path"] = [ADDRESS]
                    data["control"]["controller"] = ADDRESS
                if kind == "multisig":
                    data["control"]["signers_required"] = 2
                    data["control"]["signers_total"] = 3
                data["answer"]["color"] = "GREEN"
                with self.assertRaises(ValueError):
                    Receipt.from_dict(data)

    def test_validate_no_wait_without_a_controller(self):
        data = sample_receipt().to_dict()
        data["control"].update(kind="none", path=[], controller=None)
        data["control"]["delay_seconds"] = 1
        with self.assertRaisesRegex(ValueError, "or delay"):
            Receipt.from_dict(data)

    def test_validate_rejects_more_than_six_fractional_digits(self):
        data = sample_receipt().to_dict()
        data["read_at"]["utc"] = "2026-12-10T12:00:00.1234567Z"
        with self.assertRaisesRegex(ValueError, "ISO 8601"):
            Receipt.from_dict(data)

    def test_validate_rejects_non_semantic_tool_version(self):
        data = sample_receipt().to_dict()
        data["tool"]["version"] = "release-1"
        with self.assertRaisesRegex(ValueError, "three numeric parts"):
            Receipt.from_dict(data)

    def test_validate_rejects_non_plain_chain_name(self):
        data = sample_receipt().to_dict()
        data["subject"]["chain"] = "Test Network"
        with self.assertRaisesRegex(ValueError, "lowercase name"):
            Receipt.from_dict(data)

    def test_validate_rejects_one_signer_multisig_with_yellow_or_green(self):
        for color in ("YELLOW", "GREEN"):
            with self.subTest(color=color):
                data = sample_receipt().to_dict()
                data["code"]["is_proxy"] = True
                data["code"]["proxy_kind"] = "eip1967"
                data["control"]["path"] = [ADDRESS]
                data["control"]["controller"] = ADDRESS
                data["control"]["kind"] = "multisig"
                data["control"]["signers_required"] = 1
                data["control"]["signers_total"] = 3
                data["answer"]["color"] = color
                data["answer"]["sentence"] = "Unclassified answer."
                with self.assertRaisesRegex(ValueError, "one-signer multisig"):
                    Receipt.from_dict(data)

    def test_validate_rejects_green_short_timelock(self):
        data = sample_receipt().to_dict()
        data["code"]["is_proxy"] = True
        data["code"]["proxy_kind"] = "eip1967"
        data["control"]["path"] = [ADDRESS]
        data["control"]["controller"] = ADDRESS
        data["control"]["kind"] = "timelock"
        data["control"]["delay_seconds"] = 86399
        with self.assertRaisesRegex(ValueError, "short-delay timelock"):
            Receipt.from_dict(data)

    def test_validate_rejects_upgradeable_proxy_with_none_control(self):
        data = sample_receipt().to_dict()
        message = "A proxy with an upgrade slot cannot be recorded as having no upgrade path."
        for kind in ("eip1967", "uups", "beacon", "compound", "zeppelinos",
                     "unrecognized", "delegated"):
            data["code"].update(is_proxy=kind != "delegated", proxy_kind=kind)
            with self.subTest(kind=kind):
                with self.assertRaises(ValueError) as error:
                    Receipt.from_dict(data)
                self.assertEqual(str(error.exception), message)

    def test_validate_rejects_non_proxy_with_implementation(self):
        data = sample_receipt().to_dict()
        data["code"]["implementation"] = ADDRESS
        data["code"]["implementation_code_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "null when is_proxy is false"):
            Receipt.from_dict(data)

    def test_validate_rejects_leading_sentence_whitespace(self):
        data = sample_receipt().to_dict()
        data["answer"]["sentence"] = " " + data["answer"]["sentence"]
        with self.assertRaisesRegex(ValueError, "leading or trailing whitespace"):
            Receipt.from_dict(data)

    def test_validate_rejects_pending_equal_to_controller(self):
        data = sample_receipt().to_dict()
        data["code"]["is_proxy"] = True
        data["code"]["proxy_kind"] = "eip1967"
        data["control"]["path"] = [ADDRESS]
        data["control"]["controller"] = ADDRESS
        data["control"]["pending"] = ADDRESS
        data["control"]["kind"] = "one_key"
        data["answer"]["color"] = "RED"
        data["answer"]["sentence"] = "Yes. Unsafe."
        with self.assertRaisesRegex(ValueError, "must not equal"):
            Receipt.from_dict(data)

    def test_validate_rejects_duplicate_path_addresses(self):
        data = sample_receipt().to_dict()
        data["code"]["is_proxy"] = True
        data["code"]["proxy_kind"] = "eip1967"
        data["control"]["path"] = [ADDRESS, ADDRESS]
        data["control"]["controller"] = ADDRESS
        data["control"]["kind"] = "one_key"
        data["answer"]["color"] = "RED"
        data["answer"]["sentence"] = "Yes. Unsafe."
        with self.assertRaisesRegex(ValueError, "duplicate addresses"):
            Receipt.from_dict(data)

    def test_validate_rejects_unicode_digits_in_tool_version(self):
        data = sample_receipt().to_dict()
        data["tool"]["version"] = "٠.١.٠"
        with self.assertRaisesRegex(ValueError, "three numeric parts"):
            Receipt.from_dict(data)

    def test_validate_rejects_malformed_decided_by_address(self):
        data = sample_receipt().to_dict()
        data["control"]["decided_by"] = "0x1234"
        with self.assertRaisesRegex(ValueError, "control.decided_by"):
            Receipt.from_dict(data)

    def test_validate_rejects_delegated_code_without_one_key_control(self):
        data = sample_receipt().to_dict()
        data["code"]["proxy_kind"] = "delegated"
        data["control"]["kind"] = "unknown"
        with self.assertRaisesRegex(ValueError, "one_key control"):
            Receipt.from_dict(data)


if __name__ == "__main__":
    unittest.main()
