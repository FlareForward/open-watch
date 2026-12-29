"""Render a standalone aggregate-only protocol TVA dashboard."""

from collections import Counter
from html import escape


STYLE = """
:root {
  color-scheme: light;
  --ink: #15292c;
  --muted: #3e5659;
  --paper: #f4f5ed;
  --line: #cad4cd;
  --panel: #fff;
  --accent: #153f39;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--paper); color: var(--ink);
       font: 1rem/1.55 system-ui, sans-serif; }
a { color: #0c5c52; text-underline-offset: .2em; }
a:focus-visible { outline: 3px solid #b04f1c; outline-offset: 4px; }
.skip { position: absolute; left: 1rem; top: -10rem; background: white; padding: .7rem; }
.skip:focus { top: 1rem; }
.wrap { width: min(100% - 2rem, 68rem); margin-inline: auto; }
header { background: var(--accent); color: #fff; padding: 2.2rem 0 2.7rem; }
header p { margin: .5rem 0 0; }
header .muted { color: #dfebe4; }
h1, h2, h3 { line-height: 1.18; }
h1 { font-size: clamp(2rem, 6vw, 3.5rem); margin: .55rem 0; letter-spacing: -.035em; }
h2 { margin: 0 0 .65rem; font-size: clamp(1.38rem, 4vw, 1.85rem); letter-spacing: -.02em; }
section { margin: 2.25rem 0; }
.status { color: #1d3029; background: #eddaa5; display: inline-block; font-weight: 700;
          padding: .28rem .65rem; border-radius: .25rem; }
.muted { color: var(--muted); }
.metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 13rem), 1fr));
           gap: .75rem; margin: 0; }
.metrics div, .notice { padding: .95rem 1rem; border: 1px solid var(--line);
                        border-radius: .45rem; background: var(--panel); }
.metrics dt { font-weight: 650; }
.metrics dd { font-size: 1.38rem; font-weight: 750; margin: .15rem 0 0; }
.total { font-size: clamp(2.25rem, 8vw, 4.4rem); font-weight: 760; line-height: 1.05;
         letter-spacing: -.035em; margin: .6rem 0; }
table { width: 100%; border-collapse: collapse; background: var(--panel); }
caption { text-align: left; font-weight: 700; padding: .55rem 0; }
tr { border-bottom: 1px solid var(--line); }
thead { background: #e4eee8; color: #22433c; }
th, td { padding: .62rem .72rem; text-align: left; vertical-align: top; }
td, th, dd, h1, .total, p { overflow-wrap: anywhere; }
code { overflow-wrap: anywhere; }
.num { font-variant-numeric: tabular-nums; }
.flow { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 12rem), 1fr));
        gap: .75rem; padding-inline-start: 1.3rem; }
.flow li { min-width: 0; padding: .5rem .75rem; }
footer { border-top: 1px solid var(--line); padding: 1rem 0 2rem; }
@media (max-width: 36rem) { th, td { padding: .4rem .28rem; font-size: .88rem; } }
"""


def heading(value):
    return escape(str(value))


def dollars(value):
    if value is None:
        return 'Unknown'
    whole, point, fraction = value.partition('.')
    return '$' + format(int(whole), ',') + '.' + (fraction if point else '').ljust(2, '0')


def units(item):
    if item['token_units'] is not None:
        return heading(item['token_units'])
    if item['base_units'] is not None:
        return heading(item['base_units']) + ' base units; decimals unknown'
    return 'Unknown'


def table(caption, columns, rows):
    heads = ''.join(f'<th scope="col">{heading(title)}</th>' for title in columns)
    body = ''.join(
        f'<tr><th scope="row">{first}</th>' + ''.join(f'<td>{item}</td>' for item in rest) + '</tr>'
        for first, *rest in rows
    )
    return (f'<table><caption>{heading(caption)}</caption><thead><tr>{heads}</tr></thead>'
            f'<tbody>{body}</tbody></table>')


def coverage_labels(entries, field):
    counts = Counter(entry[field].casefold() for entry in entries.values())
    labels = {}
    for address, entry in entries.items():
        value = entry[field]
        label = heading(value)
        if counts[value.casefold()] > 1:
            label += f' · <code>{heading(address)}</code>'
        labels[address] = label
    return labels


def render(report):
    tokens = report['tokens']
    asset_labels = coverage_labels(tokens, 'symbol')
    contract_labels = coverage_labels(report['contracts'], 'name')
    sample = report['sample']
    count = report['counts']
    scope = report['scope']
    checked_at = heading(report['checked_at'])
    max_age = report['max_price_age_seconds']
    sample_banner = ('<span class="status">Fictional sample · all values are simulated</span>'
                     if sample else '')
    readiness = ('Some requested values are unknown.' if report['partial']
                 else 'All requested reads and USD estimates are available for this scope.')
    if count['unknown_allowances'] or count['unknown_balances']:
        readiness += ' Permission and empty-balance counts may be lower bounds.'

    metrics = [
        ('Wallets checked', count['wallets_checked']),
        ('Wallets with active approvals', count['wallets_with_outstanding_approvals']),
        ('Approval relationships checked', count['approval_relationships_checked']),
        ('Outstanding approvals', count['outstanding_approval_relationships']),
        ('Unlimited approvals', count['unlimited_approval_relationships']),
        ('Approvals on empty balances', count['empty_approval_relationships']),
        ('Unknown allowance reads', count['unknown_allowances']),
        ('Unknown wallet/token balance reads', count['unknown_balances']),
    ]
    metric_html = ''.join(f'<div><dt>{heading(label)}</dt><dd class="num">{value:,}</dd></div>'
                          for label, value in metrics)

    coverage = report['combined']['coverage_by_token']
    overlap = report['overlap']['coverage_by_token']
    token_table = table('Deduplicated coverage by token',
                        ['Token', 'Covered units', 'USD estimate', 'Overlap in USD'],
                        [(asset_labels[asset_address], units(item), dollars(item['usd']),
                          dollars(overlap[asset_address]['usd'])) for asset_address, item in coverage.items()])

    contract_rows = []
    for spender_address, contract in report['contracts'].items():
        name = contract_labels[spender_address]
        status = 'Retired' if contract['retired'] else 'Current'
        contract_rows.append((f'{name} · {status}', 'All declared tokens', '—',
                              dollars(contract['usd']), f'{contract["outstanding_approval_relationships"]:,}'))
        contract_rows.extend(
            (f'{name} · {status}', asset_labels[asset_address], units(item), dollars(item['usd']), '—')
            for asset_address, item in contract['coverage_by_token'].items()
        )
    contract_table = table('Coverage per contract and token',
                           ['Contract', 'Token', 'Covered units', 'USD estimate', 'Approvals'], contract_rows)

    subset_rows = []
    labeled_subsets = [('Exited relationships', report['exited']), ('Retired contracts', report['retired'])]
    for name, subset in labeled_subsets:
        estimate = dollars(subset['usd']) if subset['coverage_by_token'] else 'No matching records'
        subset_rows.append((name, f'{subset["outstanding_approval_relationships"]:,}',
                            f'{subset["wallets_with_outstanding_approvals"]:,}', estimate))
    subset_table = table('Coverage inside each labeled subset',
                         ['Subset', 'Approvals', 'Wallets', 'USD estimate'], subset_rows)
    subset_token_rows = [
        (name, asset_labels[asset_address], units(item), dollars(item['usd']))
        for name, subset in labeled_subsets
        for asset_address, item in subset['coverage_by_token'].items()
    ]
    subset_tokens = (table('Labeled coverage by token',
                           ['Subset', 'Token', 'Covered units', 'USD estimate'], subset_token_rows)
                     if subset_token_rows else '<p>No supplied relationships matched either label.</p>')

    price_rows = []
    for address, meta in tokens.items():
        quote = meta['quote']
        date = f'<time datetime="{heading(quote["quoted_at"])}">{heading(quote["quoted_at"])}</time>' if quote['quoted_at'] else '—'
        price = dollars(quote['usd']) if quote['usd'] is not None else '—'
        details = (f'{price} · {heading(quote["status"])}' if quote['usd'] is not None
                   else 'Unknown · missing quote')
        decimals = (f'{meta["verified_decimals"]} verified' if meta['decimals_status'] == 'verified'
                    else f'Unknown ({heading(meta["decimals_status"])})')
        identifier = heading(address) if sample else f'<code>{heading(address)}</code>'
        price_rows.append((f'{heading(meta["symbol"])} · {identifier}',
                           decimals, details, heading(quote['source'] or '—'), date))
    price_table = table('Supplied USD quotes by token on this network',
                         ['Token', 'Decimals', 'USD per token', 'Source', 'Quote time (UTC)'], price_rows)
    unassessed = {(pair['spender'], pair['token']) for pair in scope['unassessed_pairs']}
    declarations = []
    for spender, meta in report['contracts'].items():
        for token in meta['tokens']:
            state = 'Unassessed' if (spender, token) in unassessed else 'Candidates found'
            row = [heading(meta['name']), f'<code>{heading(spender)}</code>',
                   f'{heading(tokens[token]["symbol"])} <code>{heading(token)}</code>', state]
            declarations.append([row[0], heading(token), state] if sample else row)
    headings = ['Contract', 'Token', 'History coverage'] if sample else [
        'Contract', 'Spender address', 'Token', 'History coverage',
    ]
    scope_table = table('Declared contract and token pairs', headings, declarations)

    sample_math = ''
    if sample:
        subtotals = [dollars(contract['usd']) for contract in report['contracts'].values()]
        sample_math = (f'<p>In the fictional example, {subtotals[0]} for Gym Classic plus '
                       f'{subtotals[1]} for Gym Plus minus {dollars(report["overlap"]["usd"])} '
                       f'in shared coverage gives {dollars(report["combined"]["usd"])}.</p>')

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{heading(report['protocol'])} · Total Value Approved</title>
<style>{STYLE}</style>
</head>
<body>
<a class="skip" href="#report">Skip to report</a>
<header>
  <div class="wrap">
    {sample_banner}
    <h1>{heading(report['protocol'])}</h1>
    <p>Total Value Approved</p>
    <p class="muted">{heading(report['network_name'])} · Chain ID {report['chain_id']} · Block {report['block']:,}
      · Checked <time datetime="{checked_at}">{checked_at}</time> (UTC)</p>
  </div>
</header>
<main id="report" class="wrap">
  <section aria-labelledby="combined">
    <h2 id="combined">Current covered value</h2>
    <p>How much of the current balances the listed contracts have permission to move.</p>
    <p class="total num">{dollars(report['combined']['usd'])}</p>
    <p>{heading(scope['note'])}</p>
    <p>{heading(readiness)} The combined estimate caps coverage once per wallet and token.</p>
    {token_table}
    <p><strong>Overlap across contracts:</strong> {dollars(report['overlap']['usd'])}.
       Adding contract subtotals directly can count the same tokens twice.</p>
    {sample_math}
  </section>
  <section aria-labelledby="coverage">
    <h2 id="coverage">Contract coverage</h2>
    {contract_table}
  </section>
  <section aria-labelledby="permissions">
    <h2 id="permissions">Permissions at the pinned block</h2>
    <dl class="metrics">{metric_html}</dl>
    <p class="notice">{heading(report['notes']['empty_wallet'])}</p>
    <p>A relationship is one wallet, token and spender combination. A wallet can have several approvals.</p>
  </section>
  <section aria-labelledby="labels">
    <h2 id="labels">Exited and retired coverage</h2>
    {subset_table}
    {subset_tokens}
    <p>The exited subset covers only relationships explicitly labeled exited.
       {count['unknown_exit_labels']:,} checked relationships have an unknown exit label.
       One approval can appear in both subsets. Keep these estimates separate.</p>
  </section>
  <section aria-labelledby="pricing">
    <h2 id="pricing">Prices and units</h2>
    {price_table}
    <p>Quotes can be up to {max_age:,} seconds older than the check time. Unknown includes missing,
       stale or future quotes, unreadable state and unverified token decimals.</p>
  </section>
  <section aria-labelledby="scope">
    <h2 id="scope">What the team checked</h2>
    <p>Supplied history range {scope['history_from_block']:,}–{scope['history_to_block']:,}.
       {scope['supplied_event_rows']:,} event rows, {scope['unique_events']:,} unique events and
       {scope['matched_unique_events']:,} in scope. These identify
       {scope['candidate_relationships']:,} approval relationships.</p>
    <p>{heading(scope['note'])} A declared pair with no matching history is unassessed.</p>
    {scope_table}
  </section>
  <section aria-labelledby="guide">
    <h2 id="guide">How to read this report</h2>
    <p>A canceled gym membership can leave an automatic payment in place. Similarly,
       withdrawing from a protocol can leave an approval in place.</p>
    <ol class="flow" aria-label="Report calculation flow">
      <li>Import the team’s decoded Approval events.</li>
      <li>Match declared pairs and deduplicate relationships.</li>
      <li>Read balances, permissions and decimals at one block.</li>
      <li>Cap coverage per wallet and token, then add dated USD estimates.</li>
    </ol>
    <p class="notice">{heading(report['notes']['permission'])}</p>
    <p>Review retired and exited approvals first when looking for permissions the team no
       longer expects customers to need. Wallet holders can verify any change in their own
       trusted approval manager.</p>
  </section>
</main>
<footer><div class="wrap"><a href="https://github.com/FlareForward/open-watch#readme">Open Watch README</a></div></footer>
</body>
</html>
"""
