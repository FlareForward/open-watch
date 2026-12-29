import io
import json
import unittest
from unittest.mock import patch

from openwatch import approvals as a
from openwatch.rpc import Rpc, RpcError

W, T, S, B = ['0x' + c*40 for c in 'abcd']
ROW = dict(wallet=W, token=T, spender=S, position='exited', retired=True)


def fake(*words):
    results = iter(words)
    def transport(payload):
        method = payload['method']
        if method == 'eth_chainId':
            return {'result': '0xe'}
        if method == 'eth_blockNumber':
            return {'result': '0x123'}
        assert method == 'eth_call' and payload['params'][1] == '0x123'
        value = next(results)
        if value is None:
            raise RpcError('offline')
        return {'result': hex(value)[:2]+format(value,'064x') if isinstance(value,int) else value}
    return Rpc('', transport=transport)


class Approvals(unittest.TestCase):
    def test_empty(self):
        r = a.check(fake(0,a.MAX),'flare',[ROW])
        self.assertEqual(r['covered_base_units'][T],'0')
        self.assertEqual(r['details'][0]['flags'],['unlimited','exited','retired','empty_wallet'])

    def test_revoked(self):
        r = a.check(fake(99,0),'flare',[ROW])
        self.assertEqual(r['counts']['outstanding'],0)
        self.assertEqual(r['details'][0]['flags'],[])

    def test_overlap(self):
        rows = [ROW, dict(ROW,spender=S.upper().replace('0X','0x')),dict(ROW,spender=B)]
        for balance, expected in [(10,10),(100,15)]:
            r = a.check(fake(balance,7,8),'flare',rows)
            self.assertEqual(r['covered_base_units'][T],str(expected))
            self.assertEqual(r['counts']['checked'],2)
            self.assertEqual(r['wallets_with_permissions'],1)

    def test_active(self):
        r = a.check(fake(20,5),'flare',[dict(ROW,position='active',retired=False)])
        self.assertEqual(r['details'][0]['flags'],[])
        self.assertEqual(r['counts']['outstanding'],1)

    def test_unknown(self):
        for words in [(None,5),(10,None),(10,'0x'),('0x0',0)]:
            r = a.check(fake(*words),'flare',[ROW])
            self.assertTrue(r['partial'])
            self.assertIsNone(r['covered_base_units'][T])

    def test_conflicts(self):
        for rows in [[],[{}],[ROW,dict(ROW,position='active')],[dict(ROW,retired=1)]]:
            with self.assertRaises(ValueError):
                a.validate(rows)
        with self.assertRaises(ValueError):
            a.check(fake(),'ethereum',[ROW])

    def test_encoding(self):
        rpc = fake(0,0)
        with patch.object(rpc,'eth_call',wraps=rpc.eth_call) as fn:
            a.check(rpc,'flare',[ROW])
            self.assertEqual(fn.call_args_list[0].args,(T,'0x70a08231'+'0'*24+W[2:]))
            self.assertEqual(fn.call_args_list[1].args,(T,'0xdd62ed3e'+'0'*24+W[2:]+'0'*24+S[2:]))

    def test_default_privacy(self):
        rpc = fake(1,None)
        with patch.object(a,'Rpc',return_value=rpc), patch('sys.argv',['ow','file','--chain','flare','--json']), patch.object(a.Path,'read_text',return_value=json.dumps([ROW])), patch('sys.stdout',new_callable=io.StringIO) as out:
            self.assertEqual(a.main(),2)
            self.assertNotIn(W,out.getvalue())
            self.assertNotIn(S,out.getvalue())
            self.assertIn('Revoke',json.loads(out.getvalue())['guidance'])

    def test_guided(self):
        for allowance, expected in [(0, "Zero permission"), (1, "Permission still active"),
                                    (None, "Permission unknown")]:
            rpc = fake(0, allowance)
            with patch.object(a, "Rpc", return_value=rpc), \
                    patch("sys.argv", ["ow", "--chain", "flare"]), \
                    patch("builtins.input", side_effect=[W, T, S]), \
                    patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertEqual(a.main(), 2 if allowance is None else 0)
                self.assertIn(expected, out.getvalue())

    def test_watch_recovers(self):
        rpc = fake(10, 2)
        with patch.object(a, "Rpc", return_value=rpc), \
                patch.object(rpc, "chain_id", side_effect=[RpcError("offline"), 14]), \
                patch("sys.argv", ["ow", "file", "--chain", "flare", "--json", "--watch", "60"]), \
                patch.object(a.Path, "read_text", return_value=json.dumps([ROW])), \
                patch.object(a.time, "sleep", side_effect=[None, KeyboardInterrupt]), \
                patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(a.main(), 130)
            failed, recovered = map(json.loads, out.getvalue().splitlines())
            self.assertTrue(failed["partial"])
            self.assertNotIn("covered_base_units", failed)
            self.assertEqual(recovered["covered_base_units"][T], "2")

    def test_totals_cap_each_wallet_before_adding(self):
        other = '0x' + 'e' * 40
        rows = [ROW, dict(ROW, spender=B), dict(ROW, wallet=other)]
        report = a.check(fake(100, 80, 60, 30, 10), 'flare', rows)
        self.assertEqual(report['covered_base_units'], {T: '110'})

    def test_partial_token_does_not_affect_other_tokens(self):
        other = '0x' + 'e' * 40
        rows = [ROW, dict(ROW, wallet=other), dict(ROW, token=B)]
        for words in [(20, None, 10, 5), (10, 5, None, 20)]:
            report = a.check(fake(*words, 8, 3), 'flare', rows)
            self.assertTrue(report['partial'])
            self.assertEqual(report['covered_base_units'], {T: None, B: '3'})

    def test_watch_refreshes_block_and_totals(self):
        rpc = fake()
        reads = []
        def transport(payload):
            reads.append(payload['params'][1])
            return {'result': '0x' + format(7 if len(reads) < 4 else 0, '064x')}

        with patch.object(a, 'Rpc', return_value=rpc), \
                patch.object(rpc, 'chain_id', return_value=14), \
                patch.object(rpc, 'block_number', side_effect=[10, 11]), \
                patch.object(rpc, 'transport', side_effect=transport), \
                patch('sys.argv', ['ow', 'file', '--chain', 'flare', '--json', '--watch', '60']), \
                patch.object(a.Path, 'read_text', return_value=json.dumps([ROW])), \
                patch.object(a.time, 'sleep', side_effect=[None, KeyboardInterrupt]), \
                patch('sys.stdout', new_callable=io.StringIO) as out:
            self.assertEqual(a.main(), 130)
        first, second = map(json.loads, out.getvalue().splitlines())
        self.assertEqual(reads, ['0xa', '0xa', '0xb', '0xb'])
        self.assertEqual(first['covered_base_units'][T], '7')
        self.assertEqual(second['covered_base_units'][T], '0')
