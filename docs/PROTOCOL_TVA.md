# Protocol Total Value Approved

Canceling a gym membership can leave an automatic payment active. In the same
way, withdrawing from a protocol can leave an ERC-20 approval in place. Total
Value Approved (TVA) estimates how much of the current balances the declared
contracts have permission to move.

An approval is a spending permission. It does not establish a loss, misuse, or
whether a contract owner, key holder or another person can use that permission.
An empty wallet can still have an active approval over future deposits.

## Open the fictional example

Generate the standalone dashboard and JSON locally with Python 3.10 or newer
from the repository root.

```sh
python3 -m openwatch.protocol_tva --demo --output-dir gym-sample
```

The sample works offline and uses generated fictional addresses, state and
pricing. Open `gym-sample/report.html` directly in your browser. The exact
machine-readable amounts are in `gym-sample/report.json`.

The sample’s two contracts individually cover $200 and $180. Their shared coverage
is $160, leaving $220 after capping once per wallet and token. Three of four
checked wallets still have approvals. Gym Classic is retired and one of its
customers is explicitly labeled exited. Both retired and exited subsets show
$200 because they include the same current tokens.

## Run a report with team records

Use your team’s own indexed, decoded Approval events for one network. Include
current and retired versions of the contracts you want to check and declare each
token these contracts might have permission to spend. Include earlier grants,
even when the wallet later revoked them. A history that starts after a grant may
miss that wallet. Set the supplied history range to the blocks represented by
the team’s export.

```sh
python3 -m openwatch.protocol_tva ../private-team-export.json --output-dir protocol-report
```

The output directory must be new and its parent must already exist. The tool
verifies the RPC chain ID, records a block number and uses the same pinned block
for balances, allowances and token decimals. The RPC provider sees the wallet,
spender and token addresses queried. Keep your team’s source file private.
The tool does not contact price providers, discover wallets, connect a wallet or
send transactions. BNB Smart Chain uses chain ID 56 and is available only in the
approval tools.

## Export shape

Replace the bracketed address placeholders and example names, blocks and dates
with your own checked records. The addresses identify public accounts and token
or spender contracts. All amounts and positions belong to the selected chain.

```json
{
  "protocol": "Example Protocol",
  "chain_id": 56,
  "history_from_block": 250,
  "history_to_block": 299,
  "tokens": [
    {"address": "<TOKEN>", "symbol": "TOKEN", "decimals": 6}
  ],
  "contracts": [
    {"address": "<SPENDER>", "name": "Example Classic", "retired": true, "tokens": ["<TOKEN>"]}
  ],
  "approvals": [
    {
      "wallet": "<OWNER>", "token": "<TOKEN>", "spender": "<SPENDER>",
      "block_number": 280, "log_index": 0, "value": "1000000"
    }
  ],
  "positions": [
    {"wallet": "<OWNER>", "token": "<TOKEN>", "spender": "<SPENDER>", "position": "exited"}
  ],
  "prices": [
    {
      "chain_id": 56, "token": "<TOKEN>", "usd": "2.00",
      "source": "Team’s dated quote example", "quoted_at": "2025-01-15T12:00:00Z"
    }
  ],
  "max_price_age_seconds": 86400
}
```

- `wallet` is the owner from the decoded Approval event. `token` is its emitting
  contract and `spender` is its approved address. `value` is the decoded allowance
  in integer base units, preferably as a lossless decimal string. `log_index` is the
  block-wide log index from the event. Exact repeated events are accepted. A
  conflicting record at the same block and log index is rejected. A later grant or
  revocation contributes no extra relationship. The pinned live allowance decides
  current permission.
- `positions` is optional. Each label must match a selected wallet/token/spender
  relationship. Use `active`, `exited` or `unknown`. Omitting a label leaves it
  unknown. An empty balance alone does not imply an exit. `retired` is a separate
  contract-level flag.
- `prices` is optional and accepts one USD quote per declared chain and token.
  Use a positive decimal string, an explicit source name and a full UTC timestamp
  ending in `Z`. Quotes are checked against the report’s UTC check time, which is
  separate from the pinned block number. `max_price_age_seconds` defaults to
  86400 (24 hours). The report shows each quote’s date, status and source.
- Reportable labels and quote sources are public text. Keep names, wallet
  identifiers and other personal data out of these fields. The exported wallet
  addresses and per-wallet records are omitted from both reports.

## Follow the calculation

```mermaid
flowchart TD
    A["Import team Approval history"] --> B["Match declared token and spender pairs"]
    B --> C["Deduplicate relationships"]
    C --> D["Read live state at one pinned block"]
    D --> E["Cap coverage per wallet and token"]
    D --> F["Flag missing reads and unassessed pairs"]
    E --> G["Apply verified decimals and dated quotes"]
    F --> G
    G --> H["Export aggregate HTML and JSON"]
```

Each contract subtotal caps each allowance at the corresponding wallet balance.
For the protocol total, sum allowances across declared spenders for a given wallet
and token, then cap that sum at the same balance. Add those capped amounts by
token. Overlap is the sum of the separate contract coverage amounts less the
combined coverage. Only convert and sum across tokens using their individual USD
quotes. Base-unit, token-unit and dollar amounts in JSON are exact decimal strings.

An exited customer may still have an approval for a retired contract.
Keep the estimates separate to avoid counting that coverage twice.
The exited figure covers explicitly labeled exits. Outstanding, unlimited,
empty, exited and retired approval counts describe wallet/token/spender
relationships. The wallet figures count distinct wallet addresses. If a read fails,
positive allowance and empty-balance counts are minimums across the supplied
relationships.

This is a report on supplied history. A declared pair with no matching events is
unassessed. A failed balance or allowance read makes the relevant coverage unknown.
Missing, future or stale quotes and unverified decimals make affected USD values
unknown. A known subtotal can remain available while a combined total is unknown.
The check covers standard ERC-20 approvals and does not discover downstream
Permit2 grants, NFT permissions or contract-controlled execution paths.

Exit status 0 means the requested report is complete for the declared pairs in the
supplied records. Exit status 2 means an invalid input, run failure or unknown
combined estimate. With a valid partial report, both files are saved and affected
JSON amounts are `null`. The HTML labels them **Unknown**.

[Open Watch README](../README.md)
