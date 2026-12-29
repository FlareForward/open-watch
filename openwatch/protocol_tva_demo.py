"""Fixed fictional records and an in-memory RPC for the protocol TVA demo."""

from .approvals import MAX
from .protocol_tva import build_report, parse_input, timestamp
from .rpc import Rpc, RpcError


def sample_address(number):
    return '0x' + format(number, '040x')


def fixture():
    first, second, empty, revoked, token, classic, plus = map(sample_address, range(1001, 1008))
    block = 300
    owners = {
        first: (100, {classic: MAX, plus: 80}),
        second: (30, {plus: 10}),
        empty: (0, {classic: MAX}),
        revoked: (20, {plus: 0}),
    }
    events = [
        dict(wallet=wallet, token=token, spender=spender, block_number=280,
             log_index=index, value=str(value))
        for index, (wallet, spender, value) in enumerate([
            (first, classic, MAX), (first, plus, 80), (second, plus, 10),
            (empty, classic, MAX), (revoked, plus, 10),
        ])
    ]
    events += [dict(events[-1], block_number=290, log_index=0, value='0'), dict(events[0])]
    data = dict(
        protocol='Gym Protocol', chain_id=56, history_from_block=250, history_to_block=299,
        tokens=[dict(address=token, symbol='GYM', decimals=0)],
        contracts=[dict(address=classic, name='Gym Classic', retired=True, tokens=[token]),
                   dict(address=plus, name='Gym Plus', retired=False, tokens=[token])],
        approvals=events,
        positions=[dict(wallet=first, token=token, spender=classic, position='exited')],
        prices=[dict(chain_id=56, token=token, usd='2.00',
                     source='Fictional Gym Protocol example quote', quoted_at='2025-01-15T12:00:00Z')],
    )
    words = {(token, '313ce567'): 0}
    for wallet, (balance, permissions) in owners.items():
        words[token, '70a08231' + wallet[2:].zfill(64)] = balance
        for spender, value in permissions.items():
            words[token, 'dd62ed3e' + wallet[2:].zfill(64) + spender[2:].zfill(64)] = value
    return data, words, block


def offline_rpc(words, block, chain_id=56):
    def transport(payload):
        method = payload['method']
        if method == 'eth_chainId':
            return {'result': hex(chain_id)}
        if method == 'eth_blockNumber':
            return {'result': hex(block)}
        if method == 'eth_call':
            call, tag = payload['params']
            if tag == hex(block):
                word = words.get((call['to'], call['data'][2:]))
                if word is not None:
                    return {'result': '0x' + format(word, '064x')}
        raise RpcError('Fictional RPC has no matching pinned read.')
    return Rpc('', transport=transport)


def demo():
    data, words, block = fixture()
    report = build_report(offline_rpc(words, block), parse_input(data),
                          as_of=timestamp('2025-01-15T12:30:00Z'), sample=True)
    token_names = {data['tokens'][0]['address']: 'Gym Token'}
    contract_names = {row['address']: row['name'] for row in data['contracts']}
    for total in [report['combined'], report['overlap'], report['exited'], report['retired'],
                  *report['contracts'].values()]:
        total['coverage_by_token'] = {token_names[token]: value
                                      for token, value in total['coverage_by_token'].items()}
    for contract in report['contracts'].values():
        contract['tokens'] = [token_names[token] for token in contract['tokens']]
    report['tokens'] = {token_names[token]: value for token, value in report['tokens'].items()}
    report['contracts'] = {contract_names[spender]: value for spender, value in report['contracts'].items()}
    for pair in report['scope']['unassessed_pairs']:
        pair['spender'] = contract_names[pair['spender']]
        pair['token'] = token_names[pair['token']]
    return report
