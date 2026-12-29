from copy import deepcopy
import json
import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from openwatch import approvals, chains, protocol_tva as tva
from openwatch.protocol_tva_demo import demo, fixture, offline_rpc, sample_address
from openwatch.protocol_tva_html import render


AT = tva.timestamp('2025-01-15T12:30:00Z')


class ProtocolTVA(unittest.TestCase):
    def setUp(self):
        self.data, self.words, self.block = fixture()
        self.wallets = {event['wallet'] for event in self.data['approvals']}
        self.asset_address = self.data['tokens'][0]['address']
        self.classic, self.plus = (entry['address'] for entry in self.data['contracts'])

    def report(self, chain_id=56, block=None):
        rpc = offline_rpc(self.words, self.block if block is None else block, chain_id)
        return tva.build_report(rpc, tva.parse_input(self.data), as_of=AT)

    def test_demo_totals_and_counts(self):
        report = demo()
        self.assertTrue(report['sample'])
        self.assertFalse(report['partial'])
        self.assertEqual(report['block'], self.block)
        self.assertEqual(report['chain_id'], 56)
        self.assertEqual(report['contracts']['Gym Classic']['usd'], '200')
        self.assertEqual(report['contracts']['Gym Plus']['usd'], '180')
        self.assertEqual(report['combined']['usd'], '220')
        self.assertEqual(report['overlap']['usd'], '160')
        self.assertEqual(report['overlap']['coverage_by_token']['Gym Token']['base_units'], '80')
        self.assertEqual(report['combined']['coverage_by_token']['Gym Token']['base_units'], '110')
        self.assertEqual(report['exited']['usd'], '200')
        self.assertEqual(report['exited']['wallets_with_outstanding_approvals'], 1)
        self.assertEqual(report['retired']['usd'], '200')
        self.assertEqual(report['retired']['wallets_with_outstanding_approvals'], 2)
        self.assertEqual(report['counts'], dict(
            wallets_checked=4, approval_relationships_checked=5,
            wallets_with_outstanding_approvals=3, outstanding_approval_relationships=4,
            unlimited_approval_relationships=2, empty_approval_relationships=1,
            exited_approval_relationships=1, retired_approval_relationships=2, unknown_exit_labels=4,
            unknown_allowances=0, unknown_balances=0))
        self.assertEqual(report['scope']['supplied_event_rows'], 7)
        self.assertEqual(report['scope']['unique_events'], 6)
        self.assertEqual(report['scope']['candidate_relationships'], 5)
        self.assertEqual(report['tokens']['Gym Token']['quote']['quoted_at'], '2025-01-15T12:00:00Z')

    def test_batch_reads_are_pinned_and_deduplicated(self):
        rpc = offline_rpc(self.words, self.block)
        with patch.object(rpc, 'call', wraps=rpc.call) as call:
            tva.build_report(rpc, tva.parse_input(self.data), as_of=AT)
        state = [args.args[1] for args in call.call_args_list if args.args[0] == 'eth_call']
        self.assertEqual(len(state), 10)
        self.assertEqual({params[1] for params in state}, {hex(self.block)})

    def test_duplicate_conflict_rejected_and_revoked_history_order_is_immaterial(self):
        original = self.report()
        self.data['approvals'].reverse()
        reversed_report = self.report()
        self.assertEqual(reversed_report['combined'], original['combined'])
        self.assertEqual(reversed_report['counts'], original['counts'])
        self.data['approvals'][0]['value'] = '1'
        with self.assertRaisesRegex(ValueError, 'Conflicting Approval'):
            self.report()

    def test_fully_unknown_on_no_candidates(self):
        asset = self.asset_address
        for ignored in (False, True):
            self.data['positions'] = []
            self.data['approvals'] = ([
                {'wallet': next(iter(self.wallets)), 'token': asset,
                 'spender': sample_address(2000), 'block_number': 280, 'log_index': 0, 'value': '1'}
            ] if ignored else [])
            report = self.report()
            self.assertTrue(report['partial'])
            self.assertEqual(report['counts']['wallets_checked'], 0)
            self.assertIsNone(report['combined']['usd'])
            self.assertIsNone(report['exited']['usd'])
            self.assertIsNone(report['retired']['usd'])
            self.assertEqual(len(report['scope']['unassessed_pairs']), 2)
            self.assertIn('Unassessed', render(report))

    def test_unassessed_pair_does_not_erase_other_contract_subtotal(self):
        asset = self.asset_address
        self.data['approvals'] = [event for event in self.data['approvals']
                                  if event['spender'] != self.classic]
        self.data['positions'] = []
        report = self.report()
        self.assertIsNone(report['combined']['usd'])
        self.assertIsNone(report['overlap']['usd'])
        self.assertIsNone(report['contracts'][self.classic]['usd'])
        self.assertEqual(report['contracts'][self.plus]['usd'], '180')
        self.assertEqual(report['scope']['unassessed_pairs'],
                         [{'spender': self.classic, 'token': asset}])

    def test_invalid_schema_chain_and_labels(self):
        original = self.data
        other = sample_address(20000)
        changes = [
            ('unsupported chain', lambda d: d.update(chain_id=57)),
            ('missing field', lambda d: d.pop('protocol')),
            ('wrong type', lambda d: d['contracts'][0].update(retired=1)),
            ('undeclared token', lambda d: d['contracts'][0].update(tokens=[sample_address(10000)])),
            ('wrong quote chain', lambda d: d['prices'][0].update(chain_id=14)),
            ('wrong quote token', lambda d: d['prices'][0].update(token=other)),
            ('ambiguous quote', lambda d: d['prices'].append(d['prices'][0])),
            ('negative value', lambda d: d['approvals'][0].update(value='-1')),
            ('invalid decimal', lambda d: d['tokens'][0].update(decimals=256)),
            ('outside history', lambda d: d['approvals'][0].update(block_number=400)),
            ('invalid tag', lambda d: d['positions'][0].update(position=[])),
            ('unmatched label', lambda d: d['positions'][0].update(wallet=other)),
            ('conflicting label', lambda d: d['positions'].append(dict(d['positions'][0], position='active'))),
            ('metadata wallet', lambda d: d['prices'][0].update(source=next(iter(self.wallets)))),
            ('wallet in scope', lambda d: d['approvals'][0].update(wallet=self.asset_address)),
            ('invalid date', lambda d: d['prices'][0].update(quoted_at='2025-02-30T11:00:00Z')),
            ('invalid quote', lambda d: d['prices'][0].update(usd=2.1)),
        ]
        for name, change in changes:
            with self.subTest(case=name):
                data = deepcopy(original)
                change(data)
                with self.assertRaises(ValueError):
                    tva.parse_input(data)
        self.assertNotIn('bsc', chains.CHAINS)
        self.assertEqual(approvals.APPROVAL_CHAINS['bsc'],
                         {'chain_id': 56, 'rpc': 'https://bsc-dataseed.bnbchain.org'})
        with self.assertRaisesRegex(ValueError, 'Wrong network'):
            self.report(chain_id=14)
        with self.assertRaisesRegex(ValueError, 'predates'):
            self.report(block=298)

    def test_unknown_price_and_decimals_preserve_raw_units(self):
        quote = self.data['prices'][0]
        for time, status in [('2025-01-12T12:00:00Z', 'stale'), ('2025-01-16T12:00:00Z', 'future')]:
            quote['quoted_at'] = time
            report = self.report()
            self.assertEqual(report['tokens'][self.asset_address]['quote']['status'], status)
            self.assertIsNone(report['combined']['usd'])
            self.assertEqual(report['combined']['coverage_by_token'][self.asset_address]['token_units'], '110')
        self.data['prices'] = []
        self.assertEqual(self.report()['tokens'][self.asset_address]['quote']['status'], 'missing')
        for observed, status in [(1, 'mismatch'), (None, 'unavailable')]:
            self.words[self.asset_address, '313ce567'] = observed
            report = self.report()
            self.assertEqual(report['tokens'][self.asset_address]['decimals_status'], status)
            self.assertIsNone(report['combined']['usd'])
            self.assertIsNone(report['combined']['coverage_by_token'][self.asset_address]['token_units'])
            self.assertEqual(report['combined']['coverage_by_token'][self.asset_address]['base_units'], '110')

    def test_read_failures_make_affected_totals_unknown_and_keep_known_permissions(self):
        for selector, unknown_count in [('70a08231', 'unknown_balances'), ('dd62ed3e', 'unknown_allowances')]:
            with self.subTest(selector=selector):
                key = next(key for key in self.words if key[1].startswith(selector))
                value = self.words.pop(key)
                report = self.report()
                self.words[key] = value
                self.assertTrue(report['partial'])
                self.assertEqual(report['counts'][unknown_count], 1)
                self.assertIsNone(report['combined']['coverage_by_token'][self.asset_address]['base_units'])
                self.assertIsNone(report['combined']['usd'])
                self.assertIsNone(report['overlap']['usd'])
                self.assertGreater(report['counts']['outstanding_approval_relationships'], 0)

    def test_overlap_independent_tokens_and_exact_money(self):
        wallet = self.data['approvals'][0]['wallet']
        self.words[self.asset_address, 'dd62ed3e' + wallet[2:].zfill(64) + self.classic[2:].zfill(64)] = 80
        second = sample_address(5000)
        large = approvals.MAX
        self.data['tokens'].append(dict(address=second, symbol='FRAC', decimals=255))
        self.data['contracts'][0]['tokens'].append(second)
        self.data['approvals'].append(dict(self.data['approvals'][0], token=second, log_index=100))
        self.data['prices'].append(dict(self.data['prices'][0], token=second, usd='0.000000000000000003'))
        self.words[second, '313ce567'] = 255
        self.words[second, '70a08231' + wallet[2:].zfill(64)] = large
        self.words[second, 'dd62ed3e' + wallet[2:].zfill(64) + self.classic[2:].zfill(64)] = large
        report = self.report()
        self.assertEqual(report['overlap']['coverage_by_token'][self.asset_address]['base_units'], '60')
        self.assertEqual(report['combined']['coverage_by_token'][second]['base_units'], str(large))
        exact_fraction_digits = str(large * 3).zfill(273)
        self.assertEqual(report['combined']['coverage_by_token'][second]['usd'], '0.' + exact_fraction_digits)
        self.assertEqual(report['combined']['usd'], '220.' + exact_fraction_digits)

    def test_html_overlap_warning_allows_zero_overlap(self):
        wallet = self.data['approvals'][0]['wallet']
        call = 'dd62ed3e' + wallet[2:].zfill(64) + self.classic[2:].zfill(64)
        self.words[self.asset_address, call] = 20
        report = self.report()
        self.assertEqual(report['overlap']['usd'], '0')
        self.assertIn('Adding contract subtotals directly can count the same tokens twice.', render(report))

    def test_html_distinguishes_empty_subset_from_failed_read(self):
        positions = self.data['positions']
        self.data['positions'] = []
        report = self.report()
        self.assertIsNone(report['exited']['usd'])
        empty_row = 'Exited relationships</th><td>0</td><td>0</td>'
        self.assertIn(empty_row + '<td>No matching records</td>', render(report))

        self.data['positions'] = positions
        wallet = positions[0]['wallet']
        call = 'dd62ed3e' + wallet[2:].zfill(64) + self.classic[2:].zfill(64)
        del self.words[self.asset_address, call]
        report = self.report()
        self.assertIsNone(report['exited']['usd'])
        self.assertIn(empty_row + '<td>Unknown</td>', render(report))

    def test_html_disambiguates_duplicate_coverage_labels_with_public_addresses(self):
        other_asset = sample_address(5000)
        self.data['tokens'].append({'address': other_asset, 'symbol': 'GYM', 'decimals': 0})
        self.data['contracts'][0]['tokens'].append(other_asset)
        self.data['contracts'][1]['name'] = 'Gym Classic'
        doc = render(self.report())

        coverage = doc.split('<caption>Deduplicated coverage by token</caption>')[1].split('</table>')[0]
        contracts = doc.split('<caption>Coverage per contract and token</caption>')[1].split('</table>')[0]
        subsets = doc.split('<caption>Labeled coverage by token</caption>')[1].split('</table>')[0]
        for table in (coverage, contracts, subsets):
            for asset_address in (self.asset_address, other_asset):
                self.assertIn(f'GYM · <code>{asset_address}</code>', table)
        for spender_address in (self.classic, self.plus):
            self.assertIn(f'Gym Classic · <code>{spender_address}</code>', contracts)

    def test_outputs_are_aggregate_and_escape_labels(self):
        self.data['protocol'] = '<img src="never">'
        report = self.report()
        report_html = render(report)
        report_json = json.dumps(report)
        for wallet in self.wallets:
            self.assertNotIn(wallet, report_json.lower())
            self.assertNotIn(wallet, report_html.lower())
        self.assertNotIn('"wallet":', report_json)
        self.assertNotIn('<script', report_html)
        self.assertNotIn('<img', report_html)
        self.assertNotIn('<link', report_html)
        self.assertIn('&lt;img', report_html)
        self.assertIn('name="viewport"', report_html)
        html = render(demo())
        self.assertIn('Fictional sample', html)
        self.assertNotRegex(html, r'0x[a-fA-F0-9]{40}')
        self.assertNotRegex(json.dumps(demo()), r'0x[a-fA-F0-9]{40}')
        for amount in ('$200.00', '$180.00', '$220.00', '$160.00'):
            self.assertIn(amount, html)

    def test_cli_demo_writes_both_reports_and_refuses_overwrite(self):
        with TemporaryDirectory() as root:
            path = Path(root) / 'results'
            with patch('sys.argv', ['tva', '--demo', '--output-dir', str(path)]), \
                    patch.object(tva, 'Rpc', side_effect=AssertionError('Unexpected online client')), \
                    patch('sys.stderr', new_callable=io.StringIO), \
                    patch('sys.stdout', new_callable=io.StringIO):
                self.assertEqual(tva.main(), 0)
                original = (path / 'report.json').read_text()
                with self.assertRaises(SystemExit):
                    tva.main()
                self.assertEqual((path / 'report.json').read_text(), original)
                self.assertEqual(json.loads(original)['combined']['usd'], '220')
                self.assertTrue((path / 'report.html').is_file())
