"""Check Total Value Approved (TVA) for listed ERC-20 permissions at one block."""
import argparse
import json
import re
import time
from pathlib import Path

from .chains import CHAINS
from .rpc import Rpc, RpcError

APPROVAL_CHAINS = {
    **CHAINS,
    'bsc': {'chain_id': 56, 'rpc': 'https://bsc-dataseed.bnbchain.org'},
}
MAX = 2**256 - 1
GUIDE = ("Disconnecting or unstaking does not revoke a permission. In your trusted "
         "wallet approval manager, verify network, token and spender. For unwanted "
         "access choose Revoke, verify a zero allowance before confirming in your "
         "wallet, wait for confirmation and rerun this check. Never enter a seed phrase.")


def address(value):
    if not isinstance(value, str) or not re.fullmatch(r"0x[a-fA-F0-9]{40}", value) or not int(value, 16):
        raise ValueError("Expected a nonzero public address.")
    return value.lower()


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON key.")
    return result


def validate(rows):
    if not isinstance(rows, list) or not rows:
        raise ValueError("Supply a nonempty list.")
    groups, retired_by_spender = {}, {}
    for row in rows:
        if not isinstance(row, dict) or row.keys() - {'wallet','token','spender','position','retired'}:
            raise ValueError("Unexpected input fields.")
        wallet, token, spender = (address(row.get(k)) for k in ('wallet','token','spender'))
        position, retired = row.get('position', 'unknown'), row.get('retired')
        if position not in ('active','exited','unknown') or (retired is not None and type(retired) is not bool):
            raise ValueError("Invalid position or retired flag.")
        if retired_by_spender.setdefault(spender, retired) != retired:
            raise ValueError("Conflicting retirement labels.")
        group = groups.setdefault((wallet, token), {})
        if group.setdefault(spender, (position, retired)) != (position, retired):
            raise ValueError("Conflicting position labels.")
    return groups


def read_word(rpc, token, selector, *args):
    data = '0x' + selector + ''.join(a[2:].zfill(64) for a in args)
    try:
        value = rpc.eth_call(token, data)
    except RpcError:
        return None
    if not isinstance(value, str) or not re.fullmatch(r'0x[0-9a-fA-F]{64}', value):
        return None
    return int(value, 16)


def check(rpc, chain, rows):
    return snapshot(rpc, chain, validate(rows))


def snapshot(rpc, chain, groups, minimum_block=0):
    """Read one block for validated wallet/token groups."""
    if rpc.chain_id() != APPROVAL_CHAINS[chain]['chain_id']:
        raise ValueError("Wrong network.")
    block = rpc.block_number()
    if block < minimum_block:
        raise ValueError("The RPC block predates the supplied history.")
    rpc.pin_block(block)
    totals, details, wallets = {}, [], set()
    counts = dict(checked=0, outstanding=0, unlimited=0, exited=0, retired=0,
                  empty_wallet=0, unknown_allowances=0, unknown_balances=0)
    for (wallet, token), spenders in groups.items():
        balance = read_word(rpc, token, '70a08231', wallet)
        counts['unknown_balances'] += balance is None
        known, complete = 0, balance is not None
        for spender, (position, retired) in spenders.items():
            amount = read_word(rpc, token, 'dd62ed3e', wallet, spender)
            counts['checked'] += 1
            flags = []
            if amount is None:
                complete = False
                counts['unknown_allowances'] += 1
                flags.append('unknown allowance')
            elif amount:
                wallets.add(wallet)
                counts['outstanding'] += 1
                known += amount
                for key, match in [('unlimited', amount == MAX), ('exited', position == 'exited'),
                                   ('retired', retired), ('empty_wallet', balance == 0)]:
                    if match:
                        counts[key] += 1
                        flags.append(key)
            if balance is None:
                flags.append('unknown balance')
            details.append(dict(wallet=wallet, token=token, spender=spender, flags=flags,
                                allowance=None if amount is None else str(amount),
                                balance=None if balance is None else str(balance)))
        previous = totals.get(token, 0)
        totals[token] = previous + min(balance, known) if complete and previous is not None else None
    return dict(chain=chain, block=block, counts=counts, wallets_with_permissions=len(wallets),
                partial=any(v is None for v in totals.values()),
                covered_base_units={k: None if v is None else str(v) for k,v in totals.items()},
                details=details, guidance=GUIDE)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', type=Path, nargs='?', help='Omit for a guided check.')
    parser.add_argument('--chain', choices=APPROVAL_CHAINS, required=True)
    parser.add_argument('--details', action='store_true', help='Include private per-wallet rows.')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--watch', type=int, metavar='SECONDS',
                        help='Repeat a list check in the foreground, minimum 60 seconds.')
    args = parser.parse_args()
    if args.watch is not None and (not 60 <= args.watch <= 2147483647 or args.file is None):
        parser.error("Watch needs a list file and an interval of 60 to 2147483647 seconds.")
    try:
        if args.file is None:
            if args.json:
                parser.error("JSON mode requires a list file.")
            print("Read-only check on", args.chain)
            print("Use public addresses only. The network provider sees these addresses.")
            print("Never enter a private key or recovery phrase.")
            rows = [dict(wallet=address(input("Your public wallet address: ").strip()),
                         token=address(input("Token contract address: ").strip()),
                         spender=address(input("Approved spender address: ").strip()))]
            args.details = True
        else:
            rows = json.loads(args.file.read_text(encoding='utf8'), object_pairs_hook=unique)
        validate(rows)
    except (EOFError, OSError, ValueError, RecursionError):
        parser.error("Check the supplied addresses or list format.")
    rpc = Rpc(APPROVAL_CHAINS[args.chain]['rpc'])
    while True:
        try:
            report = check(rpc, args.chain, rows)
        except (RpcError, ValueError):
            error = "Unknown exposure. Check network and RPC availability."
            print(json.dumps(dict(chain=args.chain, partial=True, error=error))
                  if args.json else error, flush=True)
            result = 2
        else:
            result = display(report, args)
        if args.watch is None:
            return result
        try:
            time.sleep(args.watch)
        except KeyboardInterrupt:
            return 130


def display(report, args):
    if not args.details:
        del report['details']
    if args.json:
        print(json.dumps(report), flush=True)
    else:
        print(args.chain, 'block', report['block'], 'PARTIAL' if report['partial'] else 'Supplied pairs only')
        print('Wallets with permissions:', report['wallets_with_permissions'])
        for key, value in report['counts'].items():
            print(key.replace('_', ' ').capitalize(), value)
        for token, value in report['covered_base_units'].items():
            print(token, 'TVA (raw units):', value if value is not None else 'unknown')
        for row in report.get('details', []):
            print(row['wallet'], 'token', row['token'], 'spender', row['spender'],
                  'allowance (raw units)', row['allowance'] or 'unknown', *row['flags'])
        if args.file is None:
            if report['counts']['unknown_allowances']:
                print("Permission unknown. Check again before relying on this result.")
            elif report['counts']['outstanding']:
                print("Permission still active. Review whether you need it.")
            else:
                print("Zero permission for this token and spender at this block.")
        print('An empty wallet can still have permissions over future deposits.')
        print(GUIDE, flush=True)
    return 2 if report['partial'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
