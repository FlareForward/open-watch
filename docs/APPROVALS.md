# Total Value Approved (TVA)

A wallet with no tokens can still have a permission that applies to future deposits.
This optional check reads standard ERC-20 balances and allowances. It never asks for a
wallet connection or private key. The network provider can see the addresses queried.

## How much of my balance is covered?

Suppose you hold 100 tokens. One spender has permission to use 80 and another
can use 60. Together they can cover at most **100** of your current tokens.
A second wallet with 30 tokens and a limit of 10 adds **10**, for a TVA of
**110** across the two wallets. Repeating a row adds nothing.

If you withdraw everything, TVA falls to zero. The approval can still be active.
Check the outstanding count even when the total is zero. TVA estimates current
coverage for each token separately. It does not measure losses or value locked.

## Check one approval

From the repository root, run this for Flare:

```sh
python3 -m openwatch.approvals --chain flare
```

Enter your public wallet address, the token contract address and the spender
shown in your wallet's approval history. The spender is the address you approved,
which can be a contract or an individual account. Use the correct network. This prints the addresses locally.
If the permission is still active, follow the steps below.

## Check a project or several approvals

Save a private JSON list outside the repository. Replace all three placeholders
with the public addresses of your wallet, the token and the address you approved
(the spender). Verify the addresses against your wallet history and the project's
published records. Never paste a recovery phrase. Repeat for every permission you
want to check, including previous versions of the contract.

```json
[
  {
    "wallet": "<WALLET_ADDRESS>",
    "token": "<TOKEN_ADDRESS>",
    "spender": "<SPENDER_ADDRESS>",
    "position": "exited",
    "retired": true
  }
]
```

From the repository root, for a Flare list:

```sh
python3 -m openwatch.approvals --chain flare ../permissions.json --details
```

Use a separate list per network. Omit --details to hide individual wallets and
spenders. Add --json for periodic checks. For a foreground monitor, add
`--watch 300` to repeat every five minutes after each run. A network failure
prints an unknown result and retries on the next interval. Stop with Ctrl+C.
The list is loaded once. Restart after changing addresses or labels.
No background service or external alerts are installed.
Position (active, exited or unknown) and retired (true or false) are optional
labels you supply. Omit them if unsure. Use the same retirement label throughout
for a given spender. An empty balance alone does not prove an exit.

## How the monitor repeats

```sh
python3 -m openwatch.approvals --chain flare ../permissions.json --json --watch 300
```

```mermaid
flowchart TD
    A[Load and validate the list once] --> B{Network and block available?}
    B -->|Yes| C[Read balances and allowances at that block]
    B -->|No| D[Report unknown for this run]
    C --> E[Calculate TVA per token and mark incomplete totals unknown]
    E --> F[Print one report]
    D --> G{Watch enabled?}
    F --> G
    G -->|Yes| H[Wait for the selected interval]
    H --> B
    G -->|No| I[Exit]
```

Each JSON line is one run. Read `partial` first. If true, check for an
`error` or a null total in `covered_base_units`. Never substitute zero for
missing data. If allowance reads are missing, the outstanding permission count
and the number of wallets with permissions are minimums. Both count only
confirmed permissions. A new run requests the latest block, which may be unchanged.

## What to do if you see an old permission

1. Match the network, token address and spender in the detailed report. Check whether any
   active service still needs the permission. Revoking can interrupt those services.
2. Open your trusted wallet's approval manager or type revoke.cash yourself if the network
   is supported. Avoid links in replies and direct messages. Disconnecting a site leaves
   permissions in place.
3. Choose Revoke for that precise permission. Check the wallet preview for the expected
   token, spender and a zero spending limit. Stop if it requests a transfer, a new
   positive limit or a recovery phrase. Network gas may be required.
4. After the transaction confirms, rerun with --details at a later block. Check for
   allowance 0. Unknown means you still need to verify. Revoking cannot recover past transfers.

## Coverage

Each run uses one block number. For each wallet and token we add individual
allowances once per spender, cap at the balance and then sum by token. Values
are raw integer base units. For example, 1000000 means one token with six decimals.
Do not sum different tokens. Unlimited denotes the maximum 256-bit integer.
Labels can overlap. A permission does not prove a contract can misuse it.

Exit 0 means the requested reads completed, even when approvals remain. Exit 2
means invalid inputs or incomplete reads. A missing read makes that token's total
unknown. A report covers only listed pairs. It does not discover wallets, check
NFT permissions or downstream Permit2 grants, calculate dollars,
or affect certification. Do not publish individual records.

For team-supplied Approval history and aggregate USD reports, see [Protocol TVA](PROTOCOL_TVA.md).
