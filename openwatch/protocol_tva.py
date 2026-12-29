"""Report aggregate ERC-20 approval coverage from a team's own decoded history."""

import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal, localcontext
import json
from pathlib import Path
import re

from .approvals import APPROVAL_CHAINS, MAX, address, read_word, snapshot, unique, validate
from .rpc import Rpc, RpcError


NETWORKS = {config['chain_id']: name for name, config in APPROVAL_CHAINS.items()}
NETWORK_NAMES = {'bsc': 'BNB Smart Chain', 'base': 'Base', 'arbitrum': 'Arbitrum',
                 'ethereum': 'Ethereum', 'flare': 'Flare', 'songbird': 'Songbird',
                 'coston': 'Coston', 'coston2': 'Coston2'}

SCOPE_NOTE = ('Coverage reflects only the declared token and spender pairs found in the team’s '
              'supplied Approval history. Missing or out-of-range records can leave active '
              'permissions out of the report.')
PERMISSION_NOTE = ('An allowance is a spending permission. This report measures current token '
                   'coverage. It does not establish a loss, misuse, or whether a contract owner, '
                   'key holder or other person can use the permission.')
EMPTY_NOTE = ('A wallet with an empty balance can still have an active permission over '
              'future deposits.')


def fields(value, required, optional=''):
    expected = set(required.split())
    if (not isinstance(value, dict) or not expected <= value.keys()
            or value.keys() - expected - set(optional.split())):
        raise ValueError('Missing or unexpected input fields.')


def array(value):
    if not isinstance(value, list):
        raise ValueError('Expected an array.')
    return value


def integer(value, maximum=MAX):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError('Expected a bounded nonnegative integer.')
    return value


def public_text(value):
    if (not isinstance(value, str) or not value.strip() or len(value) > 100
            or any(not char.isprintable() for char in value)
            or re.search(r'[a-fA-F0-9]{40}', value)):
        raise ValueError('Invalid public label or source.')
    return value.strip()


def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(
            r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', value):
        raise ValueError('Expected a full UTC date and time ending in Z.')
    return datetime.fromisoformat(value[:-1] + '+00:00')


def stamp(value):
    return value.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def parse_input(data):
    fields(data, 'protocol chain_id tokens contracts history_from_block history_to_block approvals',
           'positions prices max_price_age_seconds')
    protocol = public_text(data['protocol'])
    chain_id = integer(data['chain_id'])
    if chain_id not in NETWORKS:
        raise ValueError('Unsupported approval network.')
    start = integer(data['history_from_block'])
    end = integer(data['history_to_block'])
    if start > end:
        raise ValueError('History block range is reversed.')
    age = integer(data.get('max_price_age_seconds', 86400), 2147483647)

    tokens = {}
    for row in array(data['tokens']):
        fields(row, 'address symbol decimals')
        token = address(row['address'])
        if token in tokens:
            raise ValueError('Duplicate token declaration.')
        tokens[token] = {'symbol': public_text(row['symbol']),
                         'expected_decimals': integer(row['decimals'], 255)}

    contracts = {}
    for row in array(data['contracts']):
        fields(row, 'address name retired tokens')
        spender = address(row['address'])
        allowed = [address(token) for token in array(row['tokens'])]
        if (spender in contracts or not allowed or len(set(allowed)) != len(allowed)
                or set(allowed) - tokens.keys() or type(row['retired']) is not bool):
            raise ValueError('Invalid contract or token pair declaration.')
        contracts[spender] = {'name': public_text(row['name']), 'retired': row['retired'],
                              'tokens': allowed}
    if not contracts or set(tokens) != {token for row in contracts.values() for token in row['tokens']}:
        raise ValueError('Declare at least one contract and assign every token to a contract.')

    events, candidates = {}, {}
    matched_events = 0
    for row in array(data['approvals']):
        fields(row, 'wallet token spender block_number log_index value')
        wallet, token, spender = (address(row[key]) for key in ('wallet', 'token', 'spender'))
        block, log_index = integer(row['block_number']), integer(row['log_index'])
        amount = row['value']
        if isinstance(amount, str) and re.fullmatch(r'(0|[1-9][0-9]{0,77})', amount):
            amount = int(amount)
        amount = integer(amount)
        if wallet in tokens or wallet in contracts:
            raise ValueError('A history wallet cannot also be an address published in the scope.')
        if not start <= block <= end:
            raise ValueError('Approval event falls outside the supplied history range.')
        identity = (block, log_index)
        event = (wallet, token, spender, amount)
        if identity in events:
            if events[identity] != event:
                raise ValueError('Conflicting Approval events share a block and log index.')
            continue
        events[identity] = event
        if spender in contracts and token in contracts[spender]['tokens']:
            matched_events += 1
            key = (wallet, token, spender)
            candidates[key] = dict(wallet=wallet, token=token, spender=spender,
                                   retired=contracts[spender]['retired'])

    positions = {}
    for row in array(data.get('positions', [])):
        fields(row, 'wallet token spender position')
        key = tuple(address(row[k]) for k in ('wallet', 'token', 'spender'))
        position = row['position']
        if (key not in candidates or position not in ('active', 'exited', 'unknown')
                or positions.setdefault(key, position) != position):
            raise ValueError('Invalid or conflicting position label.')
        candidates[key]['position'] = position

    prices = {}
    for row in array(data.get('prices', [])):
        fields(row, 'chain_id token usd source quoted_at')
        token = address(row['token'])
        if integer(row['chain_id']) != chain_id or token not in tokens or token in prices:
            raise ValueError('Price quote has a mismatched or duplicate chain and token.')
        usd = row['usd']
        if (not isinstance(usd, str)
                or not re.fullmatch(r'(0|[1-9][0-9]{0,37})(\.[0-9]{1,38})?', usd)
                or Decimal(usd) <= 0):
            raise ValueError('A USD quote must be a positive decimal string.')
        prices[token] = dict(usd=usd, source=public_text(row['source']),
                             quoted_at=timestamp(row['quoted_at']))

    scope = dict(history_from_block=start, history_to_block=end,
                 supplied_event_rows=len(data['approvals']), unique_events=len(events),
                 matched_unique_events=matched_events, candidate_relationships=len(candidates),
                 note=SCOPE_NOTE)
    return dict(protocol=protocol, chain_id=chain_id, tokens=tokens, contracts=contracts,
                scope=scope, groups=validate(list(candidates.values())) if candidates else {},
                prices=prices, max_price_age_seconds=age)


def price_status(quote, as_of, max_age):
    if quote is None:
        return {'status': 'missing', 'usd': None, 'source': None, 'quoted_at': None}
    age = as_of - quote['quoted_at']
    status = 'available'
    if age < timedelta(0):
        status = 'future'
    elif age > timedelta(seconds=max_age):
        status = 'stale'
    return dict(quote, quoted_at=stamp(quote['quoted_at']), status=status)


def amount(rows):
    """Cap each wallet's combined permissions once per token."""
    permissions = defaultdict(int)
    balances = {}
    for row in rows:
        if row['allowance'] is None or row['balance'] is None:
            return None
        wallet = row['wallet']
        permissions[wallet] += int(row['allowance'])
        balances[wallet] = int(row['balance'])
    return sum(min(balance, permissions[wallet]) for wallet, balance in balances.items())


def approved(rows):
    return [row for row in rows if row['allowance'] not in (None, '0')]


def exposure(raw, token):
    decimals = token['verified_decimals']
    price = token['quote']
    units = None if raw is None or decimals is None else Decimal(raw).scaleb(-decimals)
    usd = None
    if units is not None and price['status'] == 'available':
        usd = units * Decimal(price['usd'])
    return dict(base_units=None if raw is None else str(raw),
                token_units=None if units is None else decimal_string(units),
                usd=None if usd is None else decimal_string(usd))


def decimal_string(value):
    text = format(value, 'f')
    return text.rstrip('0').rstrip('.') if '.' in text else text


def sum_usd(items):
    return None if None in items else decimal_string(sum(Decimal(value) for value in items))


def subset(rows, tokens, unassessed=()):
    covered = {
        asset_address: exposure(None if asset_address in unassessed else amount(group), tokens[asset_address])
        for asset_address, group in rows.items()
    }
    outstanding = approved(row for group in rows.values() for row in group)
    return dict(outstanding_approval_relationships=len(outstanding),
                wallets_with_outstanding_approvals=len({row['wallet'] for row in outstanding}),
                coverage_by_token=covered,
                usd=sum_usd([item['usd'] for item in covered.values()]) if covered else None)


def filter_rows(rows, labels):
    filtered = {}
    for token, group in rows.items():
        selected = [row for row in group if (row['wallet'], token, row['spender']) in labels]
        if selected:
            filtered[token] = selected
    return filtered


def build_report(rpc, settings, *, as_of=None, sample=False):
    chain_id = settings['chain_id']
    chain = NETWORKS[chain_id]
    scope = settings['scope']
    raw = snapshot(rpc, chain, settings['groups'], scope['history_to_block'])
    as_of = (as_of or datetime.now(timezone.utc)).replace(microsecond=0)
    tokens = {}
    for token, meta in settings['tokens'].items():
        observed = read_word(rpc, token, '313ce567')
        expected = meta['expected_decimals']
        verified = observed == expected
        tokens[token] = dict(meta, verified_decimals=observed if verified else None,
                             decimals_status='verified' if verified else
                             ('unavailable' if observed is None else 'mismatch'),
                             quote=price_status(settings['prices'].get(token), as_of,
                                                settings['max_price_age_seconds']))

    rows_by_asset = {token: [] for token in tokens}
    rows_by_contract = {spender: {token: [] for token in config['tokens']}
                        for spender, config in settings['contracts'].items()}
    for row in raw['details']:
        rows_by_asset[row['token']].append(row)
        rows_by_contract[row['spender']][row['token']].append(row)

    unassessed_pairs = [(spender, token) for spender, pairs in rows_by_contract.items()
                        for token, rows in pairs.items() if not rows]
    unassessed_tokens = {token for _, token in unassessed_pairs}
    scope = dict(scope, unassessed_pairs=[dict(spender=spender, token=token)
                                         for spender, token in unassessed_pairs])

    # ERC-20 balances and quote coefficients are bounded. This context retains
    # every digit even when adding USD amounts for tokens 255 decimal places apart.
    with localcontext() as context:
        context.prec = 500 + len(str(len(raw['details'])))
        combined = subset(rows_by_asset, tokens, unassessed_tokens)
        contracts = {}
        for spender, pairs in rows_by_contract.items():
            unassessed = {token for token, rows in pairs.items() if not rows}
            contracts[spender] = dict(settings['contracts'][spender], **subset(pairs, tokens, unassessed))
        exited_labels = {(wallet, token, spender)
                         for (wallet, token), spenders in settings['groups'].items()
                         for spender, (position, _) in spenders.items() if position == 'exited'}
        positions = [position for spenders in settings['groups'].values()
                     for position, _ in spenders.values()]
        retired_labels = {(row['wallet'], row['token'], row['spender']) for row in raw['details']
                          if contracts[row['spender']]['retired']}
        exited = subset(filter_rows(rows_by_asset, exited_labels), tokens)
        retired_rows = filter_rows(rows_by_asset, retired_labels)
        unassessed_retired = {token for spender, token in unassessed_pairs if contracts[spender]['retired']}
        for token in unassessed_retired:
            retired_rows.setdefault(token, [])
        retired = subset(retired_rows, tokens, unassessed_retired)
        overlap = {}
        for token in rows_by_asset:
            difference = None
            if combined['coverage_by_token'][token]['base_units'] is not None:
                contract_units = [int(contract['coverage_by_token'][token]['base_units'])
                                  for contract in contracts.values() if token in contract['tokens']]
                difference = sum(contract_units) - int(combined['coverage_by_token'][token]['base_units'])
            overlap[token] = exposure(difference, tokens[token])
        overlap_usd = sum_usd([item['usd'] for item in overlap.values()])

    counts = raw['counts']
    return dict(schema_version=1, protocol=settings['protocol'], sample=sample, network=chain,
                network_name=NETWORK_NAMES[chain], chain_id=chain_id, block=raw['block'],
                checked_at=stamp(as_of), max_price_age_seconds=settings['max_price_age_seconds'],
                scope=scope, tokens=tokens, contracts=contracts, combined=combined, exited=exited,
                retired=retired, overlap=dict(coverage_by_token=overlap, usd=overlap_usd),
                counts=dict(wallets_checked=len({row['wallet'] for row in raw['details']}),
                            approval_relationships_checked=counts['checked'],
                            wallets_with_outstanding_approvals=raw['wallets_with_permissions'],
                            outstanding_approval_relationships=counts['outstanding'],
                            unlimited_approval_relationships=counts['unlimited'],
                            empty_approval_relationships=counts['empty_wallet'],
                            exited_approval_relationships=counts['exited'],
                            retired_approval_relationships=counts['retired'],
                            unknown_exit_labels=positions.count('unknown'),
                            unknown_allowances=counts['unknown_allowances'],
                            unknown_balances=counts['unknown_balances']),
                partial=combined['usd'] is None,
                notes=dict(permission=PERMISSION_NOTE, empty_wallet=EMPTY_NOTE,
                           counts='Counts of active permissions include confirmed reads only.'))


def load_json(path):
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique)


def main():
    from .protocol_tva_html import render

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, nargs='?', help='Private team export in JSON.')
    parser.add_argument('--demo', action='store_true', help='Use an offline fictional example.')
    parser.add_argument('--output-dir', type=Path, required=True, help='A new directory for both reports.')
    args = parser.parse_args()
    if args.demo == (args.input is not None):
        parser.error('Choose either an input file or --demo.')
    if args.output_dir.exists() or args.output_dir.is_symlink():
        parser.error('The output directory already exists. Choose a new directory.')

    try:
        if args.demo:
            from .protocol_tva_demo import demo
            report = demo()
        else:
            settings = parse_input(load_json(args.input))
            rpc = Rpc(APPROVAL_CHAINS[NETWORKS[settings['chain_id']]]['rpc'])
            report = build_report(rpc, settings)
    except (OSError, ValueError, RecursionError, RpcError):
        parser.exit(2, 'Could not build the report. Check input format, network and RPC availability.\n')

    try:
        args.output_dir.mkdir()
        with (args.output_dir / 'report.html').open('x', encoding='utf-8') as html:
            html.write(render(report))
        with (args.output_dir / 'report.json').open('x', encoding='utf-8') as output:
            json.dump(report, output, indent=2)
            output.write('\n')
    except OSError:
        parser.exit(2, 'Could not write both reports. Check the parent directory and use a new path.\n')

    if report['partial']:
        print('Reports written with unknown amounts. Check read and price status.')
        return 2
    print('Wrote report.html and report.json.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
