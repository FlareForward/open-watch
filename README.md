# Open Watch

Open Watch never touches a key, never signs, never sends a transaction, and only reads the chain and your source.

## What you get

One download gives you every check. Meet the [contributors and independent projects](CREDITS.md#contributors-and-technology-partners) and see the sources behind each check. The checks are combined, kept current, and applied the same way to everyone, including the people who publish this tool.

## What can still be spent after you withdraw?

A token approval can outlast a deposit. The optional [Total Value Approved (TVA) monitor](docs/APPROVALS.md) checks the spending permissions you list and reports how much of each token they cover today. It also flags permissions that could apply to future deposits.

From the unpacked folder, try a guided check on Flare with Python 3.10 or newer.

```sh
python3 -m openwatch.approvals --chain flare
```

You need three public addresses. Have your wallet, token contract and approved spender ready. The network provider sees these addresses. No wallet connection is required.

Teams can use their own decoded Approval history to generate an aggregate [Protocol TVA report](docs/PROTOCOL_TVA.md). The guide includes a fictional example you can run offline.

## Pick your door

Is your code on GitHub?

- Yes: [use the Action](#run-it-on-every-push-with-github-actions). Nothing to install on your machine, and it checks the code again on every push.
- No, or you would rather run it yourself: [use the download](#run-it-yourself) and the three lines below.

## Run it yourself

On this page, choose the download option and save the repository as a ZIP file. Unpack it and rename the unpacked folder `open-watch`. A terminal is the text window where you type commands. Open one in the folder that contains `open-watch`. You need Python 3.10 or newer. Paste these three lines one at a time:

```sh
cd open-watch
python3 -m openwatch.check_keys --help
python3 openwatch/check_keys.py <contract-address> --chain ethereum
```

Replace `<contract-address>` with the address you want to check, including its `0x` prefix. The key check needs no other installation. An RPC is a public connection to a chain. Use `--rpc <url>` to replace a listed connection or to read another Ethereum-compatible network. A run requires `--chain` or `--rpc`. Use `--no-explorer` to skip the verified-source lookup and report `verified` as `unknown`.

The third line prints the answer in the terminal. The [receipt command](#write-a-receipt) saves the same report as a file when you want one.

Your first run works with the network off. Every source check on a folder of Solidity, every built-in selftest where a check tests itself, the runner that runs all checks, and its summary run offline. The key check needs the network because it reads the chain: it sends the address you are checking to the RPC you chose and, unless `--no-explorer` is set, to that network's public block explorer for the verified-source line. The key check sends nothing else, though a standard proxy set in your environment is honoured and a redirect from the RPC is followed. The optional tool installer also needs the network because it fetches two tools. Open Watch does not ask for an account, email, wallet, or key. A saved report is a file on your own machine until you choose to share it.

## Install the optional tools

Most checks need only Python. To add the two optional tools, run:

```sh
python3 tools/install_tools.py
```

When it finishes, it prints the `source .tools/env` line to run next. You can also run the installer with `make tools`. The installer pins `slither-analyzer==0.11.6` and `solc-select==1.2.0`. The two tools are fetched by your own machine from their own project pages. They are not part of this repository. They are needed only by the checks whose README says so. Every other check runs with Python alone.

## Credits

The [credits page](CREDITS.md) names the people, tools, standards and public reports behind our checks. It also lists [independent projects](CREDITS.md#independent-projects) with links to their original repositories and license information.

## Check a deployed contract

The key check answers one question: can one key replace this contract's code tonight?

For a UUPS proxy or a beacon, the check reads the contract's own `upgradeDelay()` (or `UPGRADE_DELAY()` if the first call reverts) and trusts the wait the chain reports.

A beacon tells other contracts which code to run. The check follows its owner and records the implementation and its fingerprint even though the beacon itself is not a proxy.

## What the colors mean

| Color | Means | Words a user sees |
|---|---|---|
| RED | one key, including a delegated plain key, can replace the contract instantly | "Yes. One wallet key can replace this contract in a single transaction, with no waiting period." |
| RED (unknown) | the contract can be replaced and the tool could not tell who controls it | "Maybe. This contract can be replaced, and this tool could not tell who controls it. Treat it as if one key can." |
| RED (unrecognized) | the contract may hand calls to replaceable code, but the tool could not identify the control path | "Maybe. This contract hands calls to other code and this tool could not tell who controls that. Treat it as if one key can change it." |
| RED (pending admin) | a pending admin is one wallet key with no waiting period | "Yes. A pending admin change hands control to one wallet key with no waiting period." |
| RED (zero delay) | the controller reports a waiting period of zero | "Yes. The timelock in front of this contract has no waiting period." Fix: "Set a waiting period of at least one day on the timelock." |
| RED (one-signer multisig) | one signer can act alone | "Yes. One signer of this multisig can replace this contract alone, with no waiting period." |
| YELLOW (multisig) | multisig requiring two or more signers, with no timelock | "Partly. It takes N signers, but once they agree the change is instant." |
| YELLOW (short delay) | timelock under 24 h; N is whole hours | "Partly. Any change must wait N hours in public, which is less than one day." Under one hour: "Partly. Any change must wait less than one hour in public, which is less than one day." |
| GREEN (timelock) | timelock of 24 h or more in front of the upgrade | "No. Any change must wait at least H hours in public before it takes effect." |
| GREEN (no upgrade path) | no recognized upgrade path | "No. This contract has no upgrade path. Its code cannot be replaced." |
| GRAY | the chain did not answer | "Could not read the chain right now. Blindness is not all-clear." |

For a known wallet key or multisig, a contract's own wait makes the answer YELLOW: "Partly." A wait gives people time to see a change coming, but the same people can still make it, so it is never GREEN. Zero means no wait, so the usual signer rules apply. An unknown controller stays RED. A pending owner or another upgrade path can still make the answer worse.

For example: "Partly. It takes 2 of 3 signers, and the contract makes every upgrade wait 72 hours in public first." Waits longer than three days are given in days, such as "10 days".

A RED one-key answer also says: "Put a timelock or a multisig in front of the admin key."

A RED answer with an unknown controller says: "Publish who controls the upgrade path, or put it behind a timelock this tool can read."

## What this check does and does not prove

- It reads code replacement through recognized proxy patterns and warns on other executable DELEGATECALL instructions.
- It does not read owner-only powers inside a non-proxy contract, such as minting, pausing, or changing an oracle.
- The proxy slots, `admin()`, `owner()`, and every other getter are trusted exactly as the chain reports them.
- A deployer who controls the proxy code can arrange a GREEN answer, and no read-only check can rule that out.
- GREEN means "nothing this tool can read says one key can" and never means "safe."
- A factory can carry the code of contracts it creates. The check ignores DELEGATECALL inside code copied by CODECOPY when the previous eight instructions give a constant source and length, or a constant source right after an INVALID byte that runs to the end of the child's own Solidity metadata. A DELEGATECALL outside those ranges still triggers "Maybe" if the check cannot identify the proxy.
- Verified source never changes the color.
- A multisig counts only if it is a standard Safe (1.3.0, 1.4.1 or 1.5.0), and any other contract that claims signers reads "Maybe."
- Diamonds, custom-slot proxies, and multisigs with modules read as "Maybe."
- Role-based executors read as "Maybe" except when the controller is a timelock. Timelock roles are not read, and its reported delay is believed.
- Nested proxies on the control path are inspected. An implementation's own storage is not what the proxy executes, so the implementation is checked for proxy shape only as a warning.
- A timelock operation that is already scheduled but not yet executed is invisible to this check.
- An owner set to the zero address reads as "Maybe."
- A Safe whose only owner is a timelock reads RED because it is a one-signer multisig.
- The control path stops after 6 hops and reads as "Maybe" when the chain continues.
- Exit code 0 means an answer was given. Exit code 2 means no answer because the chain did not respond, the address had no code, or the RPC was on the wrong network. Exit code 1 is a bug; report it through this repository's issues page after reading [SECURITY.md](SECURITY.md).

## Write a receipt

A receipt is a JSON file that records the answer and the chain read behind it. Add `--receipt` and choose the receipt kind. The default kind is `check`.

The key check leaves the signature empty so you can sign in your own wallet.

```sh
python3 -m openwatch.check_keys <contract-address> --chain ethereum --receipt receipt.json --kind check
```

## Sign in your wallet and watch a contract

For several live contracts on one chain, [sign one bundle of receipts](docs/BUNDLE.md) and get a separate badge decision for each contract.

The key check writes an unsigned receipt. Run `python3 -m openwatch.sign receipt.json` to see [what to sign](docs/RECEIPT.md#what-the-team-signs). For a single wallet, sign the first line and follow the printed instructions to attach the signature. The same command works for your [list of live contracts](docs/CONTRACT_LIST.md). Your key stays in your wallet.

For a Safe, replace `SAFE` with its address. Use `list.json` in place of `receipt.json` when signing a contract list.

1. Each owner reviews the file on their own machine and runs `python3 -m openwatch.sign receipt.json --safe SAFE --typed-data message.json`.
2. [Check your owner address and sign](#check-your-owner-address-and-sign). Send back only the signature.
3. Run `python3 -m openwatch.sign receipt.json --safe SAFE --combine OWNER1:SIG1 OWNER2:SIG2 --rpc URL` with one address and signature per signing owner. Open Watch checks the combined signatures with the Safe before saving the signed copy. Use a trusted RPC for that network, repeat `--rpc` for more checks or omit it for Flare.

If the Safe already approved the message on chain with `signMessage`, use `python3 -m openwatch.sign receipt.json --signer SAFE --signature 0x --scheme eip1271` to attach the empty value for the record to check. The Safe Transaction Builder cannot make this approval, because `signMessage` runs as a delegate call.

### Check your owner address and sign

First find the path of your owner account on your device, then run `cast wallet address --ledger --mnemonic-derivation-path "PATH"` with Foundry. **It must print your owner address. If it does not, stop and find the right path.** Always give the path: without it, the device uses its first account, which may not be your owner.

- Trezor, MetaMask and most wallets: PATH is `m/44'/60'/0'/0/N`, where N is the account number minus 1. Account 5 is `m/44'/60'/0'/0/4`.
- Ledger Live: PATH is `m/44'/60'/N'/0/0`. Account 1 is `m/44'/60'/0'/0/0`, account 2 is `m/44'/60'/1'/0/0`.
- For a Trezor, cast cannot sign this message. Use Trezor's own tool instead, writing each ' in the path as h: `trezorctl ethereum get-address -n "m/44h/60h/0h/0/N"` to check the address, then `trezorctl ethereum sign-typed-data -n "m/44h/60h/0h/0/N" message.json` to sign.

Run `cast wallet sign --ledger --mnemonic-derivation-path "PATH" --data --from-file message.json` with the same device and path. On a Ledger, cast 1.5.1 failed this step in practice with APDU error 6700 (Wrong length). If you see that, have a Trezor owner sign instead. To open a browser wallet such as Rabby instead, use `cast wallet sign --browser --data --from-file message.json`. The browser option is not yet tested on Flare.

Before you approve, check the selected owner address. Compare the chain number, Safe address and message on the device with the line Open Watch prints. If the device shows a hash instead, compare it with the printed Safe message hash. Stop if anything differs. Signing the message costs no gas and moves no funds. Send back only the signature it prints.

### Practice with your Safe

A practice signature is never posted and never earns a badge. You can practice without a receipt or contract list. Replace `SAFE` with your Safe address and `14` with your chain ID if you use another network.

```sh
python3 -m openwatch.sign --practice --safe SAFE --chain-id 14 --typed-data practice.json
```

Each owner follows the [address and signing steps](#check-your-owner-address-and-sign) with `practice.json` in place of `message.json`. The text is `Open Watch practice signature YYYY-MM-DD` with today's UTC date. If the date changes, use `--date YYYY-MM-DD` with the original date so everyone signs and checks the same message.

Give one address and signature per owner and a trusted RPC URL for the same network.

```sh
python3 -m openwatch.sign --practice --safe SAFE --chain-id 14 --combine OWNER1:SIG1 OWNER2:SIG2 --rpc URL
```

Open Watch prints `Practice passed` only if every RPC reports that the Safe rejected a damaged signature and accepted the original signatures. Otherwise it tells you why the check failed. This step attaches nothing and writes no file.

### Watch a contract

To watch a contract, run

```sh
python3 -m openwatch.watch --chain ethereum <contract-address> --receipt receipt.json --once
```

The watcher compares a fresh key check with the saved receipt. One run exits with 0 for unchanged, 1 for changed or 3 if the chain could not be read. Remove `--once` to repeat hourly or set `--every` to at least 60 seconds. Stop with Ctrl-C.

Add `--webhook URL` to send each successful read to a service you trust: the chain number, address, saved receipt id, block and time, controller, and the two code fingerprints. A read that fails sends nothing and says so. Use HTTPS except for local testing on localhost or 127.0.0.1. If set, `OPENWATCH_HEARTBEAT_TOKEN` goes to that service in the `X-OpenWatch-Token` header. A public record that issues tokens gives one only the first time it sees a signed receipt. If you lose the token, sign a fresh receipt rather than re-posting an old one.

## Send it to a public record

[Make a list of your live contracts](docs/CONTRACT_LIST.md) and sign it in your wallet. Post the signed list first. Replace `https://record.example` with the base URL of the public record you trust.

```sh
python3 -m openwatch.post list list.signed.json --to https://record.example
```

For each live address, [write a receipt](#write-a-receipt), sign it and post it soon after the read. The record checks what the chain shows when the receipt arrives.

```sh
python3 -m openwatch.post receipt receipt.signed.json --to https://record.example --token-out ../watch-tokens
```

Keep the token folder private. If the record issues a heartbeat token, Open Watch saves it there as `<chain_id>_<address>.token`. You can send an unsigned result with `--unsigned`, but it never earns a badge.

## Source checks

The `checks/` folder contains read-only scanners over Solidity source. Their Python uses only the standard library, and they do not change the source they inspect. The checks whose README says so also need Slither or a Solidity compiler.

Run every source check with:

```sh
python3 checks/run_all.py <path-to-solidity-folder>
```

Add `--out <folder>` to keep every check's complete JSON document in that folder. The sweep JSON then includes the folder under `documents`, while its `checks` list remains the short verdict and count summary.

The sweep starts with one plain-language `summary` paragraph and exact `counts` for checks that were clean, need review, or could not run. The paragraph is not a clearance. It says what the basic checks examined and reminds the reader that a person decides whether a match matters.

Run one check with this command shape:

```sh
python3 checks/<name>/check.py <path-to-solidity-folder>
```

| Name | What it catches |
|---|---|
| `uniswap-v4-hook-audit` | Seven risky Uniswap v4 hook patterns drawn from public Trail of Bits guidance. |
| `memory-bytes-element-delete-overclear-audit` | The Solidity `SOL-2026-5` memory bytes element delete compiler bug pattern. |
| `solady-oz-unreleased-dirty-bits-fix-pin-audit` | Selected unreleased GitHub fix fingerprints in Vectorized's Solady and OpenZeppelin Contracts. |
| `v4-hook-shared-delta-account-netting-audit` | Callback paths that can net one participant's credit against another participant's debt. |
| `cross-chain-message-variant-discriminator-audit` | Authenticated payloads used for value release without a bound message variant. |
| `cross-layer-canonicalization-mismatch-audit` | Raw decoded arrays that silently select one meaning before a value-moving effect. |
| `proof-success-custody-binding-audit` | Proof-gated payouts whose recipient is not bound to stored custody state. |
| `quorum-over-candidate-set-not-verified-set-audit` | Quorum gates that measure candidates or submissions instead of verified signers. |
| `solc-tstore-sstore-collision-audit` | Source and build conditions for the Solidity transient and persistent store collision bug. |
| `order-lifecycle-terminal-state-nonexclusivity` | Paired terminal payout paths that do not consume a shared lifecycle latch. |
| `dimensional-analysis-unit-mismatch-audit` | Arithmetic that may mix token, share, price, rate, decimal, or fixed-point units. |
| `sign-flip-cast-direction-reversal-audit` | Unguarded signedness or narrowing casts that can reverse transfer or accounting direction. |
| `oracle-report-future-timestamp-bound-audit` | Price and settlement reports accepted without a future-time bound or per-key ordering. |
| `spot-price-as-oracle-audit` | Manipulable pool spot values used in lending, valuation, liquidation, or share math. |
| `delegatecall-only-actions-direct-call-audit` | Proxy-action helpers whose forwarding functions remain reachable by direct call. |
| `replay-key-unauthenticated-field-binding-audit` | Replay keys that include fields not bound by the authorizing proof or signature. |
| `signature-replay-nonce-detector` | Signature paths missing a consumed nonce or matching one-time digest. |
| `verification-cache-key-underbinding-audit` | Positive verification caches whose keys omit verifier inputs. |
| `aggregate-counter-multiset-equality-audit` | Scalar counters used where per-identifier multiset equality is required. |
| `asymmetric-paired-path-invariant-guard-audit` | Inverse value paths that enforce different price, peg, freshness, or bounds checks. |
| `basket-vault-zero-cost-remint-audit` | Basket share issuance whose proportional asset contributions can all round down to zero. |
| `cap-bypassed-by-donation-audit` | Asset-entry caps bypassed by direct transfers into raw-balance-derived valuation. |
| `erc4626-aggregator-nav-donation-audit` | Aggregator net asset value that counts donated or stale-marked component value. |
| `event-state-divergence-audit` | State changes whose events are missing, partial, stale, mismatched, or ordered early. |
| `guarded-ledger-debit-mismatch-audit` | Unchecked debits guarded by a different balance ledger at the same key. |
| `hybrid-token-ledger-desync-audit` | Fungible and token-ID ledger mutations that do not reconcile every representation. |
| `nav-inclusive-decommissioned-component-audit` | Disabled components that remain included in live net asset value aggregation. |
| `reward-accumulator-checkpoint-gated-refresh-audit` | Balance-delta accumulators with a path that skips the later checkpoint refresh. |
| `nft-mint-sale-lifecycle-audit` | Capped mint, payment, access, lifecycle, and initialization patterns in NFT and fixed-price sales. |
| `bridge-proof-completeness-audit` | Cross-chain value paths with absent, optional, incomplete, replayable, or weakly bound proofs. |
| `fdc-consumer-cardinality-mismatch-audit` | Proof consumers that verify one item set but settle a separately counted set. |
| `envor-silent-fallback-audit` | Foundry environment defaults that can hide missing, empty, or malformed configuration. |
| `forge-expectrevert-vacuous-match-gate` | Foundry revert tests whose trailing or partial data may have matched too loosely. |
| `oz-wizard-injection-gate` | Vulnerable Contracts Wizard dependencies and suspicious generated scaffold identifiers. |
| `fhe-returned-handle-acl-provenance-audit` | Returned encrypted handles used before a recognized access check on the same value. |
| `permissionless-unbounded-loop-audit` | Caller-growable arrays consumed by unbounded state-changing loops. |
| `constant-read-site-checked-semantics-audit` | Overflowing constants read from both checked and unchecked Solidity contexts. |
| `exact-output-inverse-rounding-audit` | Exact-output paths whose reverse-computed input lacks a meaningful floor. |
| `magnitude-dispatched-polymorphic-parameter-audit` | Caller-controlled numbers reinterpreted by magnitude across value-moving branches. |
| `safecast-asymmetry-in-solvency-valuation-audit` | Narrowed valuation inputs hidden behind a later checked cast. |
| `owasp-sc-top10-2026-coverage-gate` | One coverage row per OWASP Smart Contract Top 10 2026 category. |
| `role-compromise-threat-model-review` | State-changing entry points grouped by privilege gate for threat-model review. |
| `vyper-compiler-bug-pin-gate` | Exact Vyper compiler pins matched against a dated advisory snapshot. |
| `approval-holder-arbitrary-call-audit` | Approval-holding contracts with caller-controlled low-level calls. |
| `caller-attested-authorization-audit` | Privileged paths that trust a caller's own external attestation without an independent binding. |
| `eip7702-delegation-audit` | Delegated-EOA assumptions, replay scope, initialization, storage, and ERC-4337 composition risks. |
| `erc2771-msgsender-identity-desync-audit` | Forwarder-aware contracts that mix contextual sender resolution with raw caller identity. |
| `erc4337-validation-phase-state-mutation` | Token authority, value movement, and attacker-directed calls reachable during account validation. |
| `non-injective-signed-message-encoding-audit` | Ambiguous packed dynamic fields whose digest reaches a signature verifier. |
| `permit-signature-verification-audit` | Permit approvals missing signer, nonce, deadline, malleability, or domain guards. |
| `zero-activation-delay-registration-audit` | Privileged registrations that become usable with no enforced activation delay. |
| `ultrafuzz-invariant-harness-methodology` | Property-lens coverage gaps in Echidna and Medusa harness names and comments. |
| `erc4626-redemption-view-mismatch-audit` | ERC-4626 share balances reported with gross conversion math instead of fee-aware redemption views. |
| `split-invariant-redemption-pricing-audit` | Redemption prices averaged across the same reserve or supply change they cause. |
| `transfer-hook-reserve-desync-audit` | Transfer-hook supply effects and pair debits that can desynchronize cached AMM reserves. |
| `self-referential-slippage-bound-audit` | Slippage bounds derived from the same quote used to size a trade. |
| `identity-keyed-guard-on-shared-invariant-audit` | Per-identity time guards applied to shared pool, supply, balance, or oracle state. |
| `partial-decode-liability-omission-audit` | Asset-side values retained while decoded or projected liability data is omitted before solvency accounting. |
| `erc4626-rate-as-oracle-audit` | Live ERC-4626 share rates used in downstream price, collateral, borrowing, or liquidation paths without smoothing or bounds. |
| `oracle-quorum-and-collateral-depth-audit` | Weak price-source quorums, unguarded same-flow price updates, and collateral capacity without market-depth bounds. |
| `access-control-missing-detector` | Externally reachable state mutations that lack an ownership or role authorization guard. |
| `guarded-delegatecall-discriminator` | Caller-controlled delegatecall destinations without a dominating destination constraint. |
| `token-moves-pair-balance-then-sync-audit` | Unprivileged AMM pair-balance debits followed by a reserve-forcing `sync()`. |
| `zero-state-branch-full-balance-payout-audit` | Degenerate-state branches that pay a contract's full balance without redemption weighting. |
| `erc4626-vault-inflation-audit` | Unmitigated proportional share minting exposed to first-depositor or donation inflation. |
| `reversible-rate-ratchet-audit` | Reversible rate observations stored as high-water values whose deltas reach accrual or payout effects. |
| `solc-compiler-bug-pin-gate` | Exact solc pins and settings matched against a dated offline compiler-bug snapshot. |
| `message-refund-unbacked-payout-audit` | Message handlers that pay out the contract's own funds on an amount or token taken from the message. |

Every check folder has its own README with what it catches, how to run it, how to read it, what it does not catch, and its public source.

## How to read results

- Every check prints one JSON document with a `status` word and its established finding layout.
- `review` means the check found something a person must read. `clean` means it examined its subject and found nothing. A more specific status explains why the check could not run.
- Every finding has `verdict: "review"`, a `why` sentence that says what caused the check to fire, and a `basis` sentence that says how sure the check can be. The basis distinguishes a text match, parsed code structure, and a version on a published affected list. None confirms a defect.
- An error verdict is never an all-clear. A check that finds nothing to examine says so as an error on purpose, so a scan of the wrong folder is not mistaken for a clean one.
- Findings take precedence over per-file errors, so a check reports review when at least one file has a finding even if another file could not be analyzed.

## Public RPCs

| Chain | Chain ID | Public RPC |
|---|---:|---|
| ethereum | 1 | `https://ethereum-rpc.publicnode.com` |
| flare | 14 | `https://flare-api.flare.network/ext/C/rpc` |
| songbird | 19 | `https://songbird-api.flare.network/ext/C/rpc` |
| coston | 16 | `https://coston-api.flare.network/ext/C/rpc` |
| coston2 | 114 | `https://coston2-api.flare.network/ext/C/rpc` |
| base | 8453 | `https://mainnet.base.org` |
| arbitrum | 42161 | `https://arb1.arbitrum.io/rpc` |

## Run it on every push with GitHub Actions

Add this workflow to a repository to scan its Solidity on every push:

```yaml
name: Open Watch
on: [push]

jobs:
  open-watch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: FlareForward/open-watch@v1
        with:
          path: contracts
```

The `v1` tag points at the first public release and moves only to a later release. To pin an exact version instead, replace `v1` with a full commit SHA from this repository.

To check deployed contracts and make review source verdicts or RED or GRAY key answers fail the job, add the addresses and enforcement inputs:

```yaml
- uses: FlareForward/open-watch@v1
  with:
    path: contracts
    addresses: |
      ethereum:0x...
      base:0x...
    enforce: true
```

The Action reads the repository's Solidity and, when addresses are given, the chosen RPC and the network's public block explorer, and sends nothing anywhere else.

Error source verdicts are listed in the job summary with their reasons and do not fail `enforce: true` unless `fail-on-error: true` is also set.

## The rules we hold ourselves to

No project can pay to change what this tool says about it. The same fixed sentences apply to everyone. Every answer is a chain fact or a source fact with a date, never an opinion.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before adding or changing a check.

Open Watch is available under the terms in [LICENSE](LICENSE).
