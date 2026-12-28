import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from openwatch.contract_list import ContractList, main


FIRST = "0x" + "11" * 20
SECOND = "0x" + "ab" * 20
MIXED = "0x" + "Ab" * 20
OLD = "0x" + "44" * 20


class ContractListTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.output = self.root / "list.json"

    def invoke(self, *args, project="Team"):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["make", "--chain", "base", "--project", project,
                         "--out", str(self.output), *args])
        return code, out.getvalue(), err.getvalue()

    def test_chain_and_on_chain_approval(self):
        self.invoke("--address", FIRST)
        data = json.loads(self.output.read_text())
        data["signature"] = {"scheme": "eip1271", "signer": SECOND, "value": "0x"}
        for chain, number in (("custom", 123456), ("songbird", 19)):
            ContractList.from_dict({**data, "chain": chain, "chain_id": number})
        for chain, number in (("custom", 0), ("custom", True), ("songbird", 14), ("other", 1)):
            with self.assertRaises(ValueError):
                ContractList.from_dict({**data, "chain": chain, "chain_id": number})
        data["signature"]["scheme"] = "eip191"
        with self.assertRaises(ValueError):
            ContractList.from_dict(data)

    def test_sorted_addresses_and_sources(self):
        code, out, err = self.invoke("--address", MIXED, FIRST, "--address", SECOND,
                                     "--retired", OLD, OLD)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(len(out.splitlines()), 3)
        for address in (FIRST, SECOND, OLD):
            self.assertIn(address + " command line", out)
        data = json.loads(self.output.read_text())
        contracts = ContractList.from_dict(data)
        self.assertEqual(data, {
            "list_version": 1, "chain": "base", "chain_id": 8453, "project": "Team",
            "live": [FIRST, SECOND], "retired": [OLD],
            "made_utc": contracts.made_utc, "signature": None,
        })
        self.assertTrue(contracts.made_utc.endswith("Z"))

    def test_json_paths_only_for_values_and_first_occurrence(self):
        source = self.root / "deploy.json"
        source.write_text(json.dumps({
            "contracts": [{"proxy": MIXED}, {"proxy": SECOND}],
            "a.b": [FIRST, False, 42, FIRST + "0"], OLD: "other",
        }))
        code, out, err = self.invoke("--from", str(source), "--key", "*")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.splitlines(), [
            FIRST + ' deploy.json:$["a.b"][0]',
            SECOND + " deploy.json:$.contracts[0].proxy",
        ])
        self.assertEqual(json.loads(self.output.read_text())["live"], [FIRST, SECOND])

    def test_default_key_takes_only_address_fields_and_never_zero(self):
        source = self.root / "latest.json"
        source.write_text(json.dumps({"contracts": {
            "A": {"address": FIRST, "owner": OLD, "pendingOwner": "0x" + "0" * 40},
            "B": {"Address": SECOND, "readback": {"owner": OLD}},
        }}))
        code, out, err = self.invoke("--from", str(source))
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(self.output.read_text())["live"], [FIRST, SECOND])
        self.assertIn("latest.json:$.contracts.A.address", out)

    def test_star_key_still_skips_zero_and_empty_source_refused(self):
        source = self.root / "deploy.json"
        source.write_text(json.dumps({"x": "0x" + "0" * 40, "y": FIRST}))
        self.assertEqual(self.invoke("--from", str(source), "--key", "*")[0], 0)
        self.assertEqual(json.loads(self.output.read_text())["live"], [FIRST])
        source.write_text(json.dumps({"owner": FIRST}))
        code, out, err = self.invoke("--from", str(source))
        self.assertEqual(code, 2)
        self.assertIn("--key", err)

    def test_zero_address_on_command_line_refused(self):
        code, out, err = self.invoke("--address", "0x" + "0" * 40)
        self.assertEqual(code, 2)
        self.assertIn("zero address", err)

    def test_refuses_blocked_paths_and_links(self):
        for name in ("Example.json", ".ENV.json", "TEST/live.json", "mock.json",
                     "fixtures/contracts.json", "sample.json"):
            source = self.root / name
            source.parent.mkdir(exist_ok=True)
            source.write_text(json.dumps([FIRST]))
            code, out, err = self.invoke("--from", str(source))
            self.assertEqual((code, out, len(err.splitlines())), (2, "", 1))
            self.assertIn("example or test files are never used", err)
        link = self.root / "deploy.json"
        link.symlink_to(source)
        self.assertEqual(self.invoke("--from", str(link))[0], 2)
        self.assertFalse(self.output.exists())

    def test_invalid_address_overlap_and_project_rejected(self):
        for args in (("--address", MIXED, "--retired", SECOND), ("--address", FIRST[:-1])):
            self.assertEqual(self.invoke(*args)[0], 2)
        for project in ("", "A" * 81, "two\nlines"):
            self.assertEqual(self.invoke("--address", FIRST, project=project)[0], 2)
        self.assertFalse(self.output.exists())
        self.assertEqual(self.invoke("--address", FIRST, project="A" * 80)[0], 0)

    def test_list_rejects_malformed_input_without_normalizing_it(self):
        self.invoke("--address", FIRST, SECOND)
        data = json.loads(self.output.read_text())
        for changes in ({"live": []}, {"live": [MIXED]}, {"live": [SECOND, FIRST]},
                        {"live": [FIRST, FIRST]}, {"chain_id": 1}, {"list_version": True},
                        {"made_utc": "2026-15-01T01:00:00Z"}, {"extra": True}):
            with self.assertRaises(ValueError):
                ContractList.from_dict({**data, **changes})
