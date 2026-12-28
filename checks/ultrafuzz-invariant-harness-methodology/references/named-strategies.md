# Named Strategies

These strategies make the selected invariant set reachable by the fuzzer.

## Strategy: Parametric Flows

- What it does: Encodes one handler per user-level action with bounded parameters for amount, actor, recipient, and mode.
- When to use: Function families with many valid input combinations, such as deposits, borrows, swaps, mints, and claims.

## Strategy: Round-Trip Pairs

- What it does: Pairs inverse actions such as deposit/withdraw, mint/redeem, stake/unstake, wrap/unwrap, or swap out/back.
- When to use: Any protocol where reversibility, fees, rounding, or accounting conservation matters.

## Strategy: Stateful Invariants

- What it does: Maintains ghost state across sequences and asserts global truths after arbitrary call orderings.
- When to use: Accounting systems, multi-user flows, reward accrual, state machines, and cumulative debt/share systems.

## Strategy: Differential Harness

- What it does: Runs the target and a reference model against equivalent inputs and compares outputs or final state.
- When to use: Math-heavy contracts, refactors, optimized implementations, codecs, pricing, and libraries with known models.

## Strategy: Actor / Handler Bounding

- What it does: Routes fuzzed actions through a handler that bounds actors, amounts, assets, selectors, and environmental state.
- When to use: Multi-user protocols where raw arbitrary calls mostly produce invalid noise.

## Strategy: Ghost-Variable Tracking

- What it does: Mirrors expected balances, liabilities, state transitions, and event-derived totals in harness-owned variables.
- When to use: Mappings are not iterable, totals are implicit, accounting is distributed, or the contract hides internal state.

## Strategy: Bounded-Actor Allowlists

- What it does: Restricts activity to a small deterministic set of actors while still exploring cross-user interactions.
- When to use: ERC20-style balances, vault shares, lending positions, delegation, approvals, and liquidation scenarios.

## Strategy: Time / Block Warping

- What it does: Adds controlled timestamp and block jumps to exercise accrual, cooldown, vesting, expiry, and oracle freshness.
- When to use: Rewards, interest, auctions, vesting, governance delay, TWAP, keepers, or expiration logic.

## Strategy: Reentrancy Handler

- What it does: Adds a malicious receiver/token/actor that attempts nested calls at callback or external-call boundaries.
- When to use: ERC777/ERC721/ERC1155 hooks, flash loans, external calls before state updates, withdrawals, swaps, and callbacks.

## Strategy: Donation / Inflation Setup

- What it does: Donates assets or manipulates pre-seeded balances to test share inflation, exchange-rate jumps, and dust capture.
- When to use: ERC4626 vaults, AMMs, staking shares, lending pools, rebasing assets, and any share-price calculation.

## Strategy: Multi-Block Sequences

- What it does: Forces sequences across multiple blocks or epochs instead of a single transaction context.
- When to use: Protocols with per-block limits, delayed settlement, checkpointing, governance, oracle windows, or rate limits.

## Strategy: Targeted-Selector Weighting

- What it does: Biases the fuzzer toward rare but important selectors or call orders while preserving sequence variation.
- When to use: Critical paths are hard to reach, setup-heavy flows exist, or unrestricted selection spends most calls on noise.

## Strategy: Boundary Amount Buckets

- What it does: Maps arbitrary fuzzed amounts into meaningful buckets such as zero, dust, one share, half balance, full balance, and max sane value.
- When to use: Rounding, fees, liquidation thresholds, allowance use, minimum liquidity, and decimal conversion edge cases.

## Strategy: Privileged-Role Probing

- What it does: Includes unauthorized actors, authorized actors, and role-transfer sequences to test access boundaries.
- When to use: Admin configuration, upgrades, guardians, pausers, minters, keepers, governance executors, and treasury actions.

## Strategy: Oracle Perturbation

- What it does: Drives mocked oracle values through stale, fresh, high, low, zero, and discontinuous price paths.
- When to use: Lending, liquidation, derivatives, vault valuation, AMM TWAP, and any external price dependency.

## Strategy: Failure-Preserving Calls

- What it does: Calls functions through low-level wrappers, updates ghosts only on success, and records expected reverts without aborting the campaign.
- When to use: Stateful fuzzing where invalid calls are expected but should not corrupt ghost state or hide later valid sequences.
