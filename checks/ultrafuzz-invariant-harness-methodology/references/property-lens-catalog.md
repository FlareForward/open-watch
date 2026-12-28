# Property Lens Catalog

These lenses support invariant enumeration before a fuzz harness is written. Each applicable lens yields at least one candidate property, while an inapplicable lens records why it does not apply.

## Lens: Conservation / Accounting

- Question: Does value created, destroyed, transferred, or escrowed reconcile across all observable balances and ghost totals?
- Solidity invariant example: `assertEq(asset.balanceOf(address(vault)) + ghostWithdrawn + ghostFees, ghostDeposited);`
- Applies to: ERC20/721 accounting, vaults, AMMs, bridges, staking, lending pools, fee collectors.

## Lens: Monotonicity

- Question: Should a counter, accumulator, index, nonce, checkpoint, or cumulative reward move in only one direction?
- Solidity invariant example: `assertGe(protocol.globalRewardIndex(), ghostLastRewardIndex);`
- Applies to: reward indices, cumulative fees, nonces, checkpoints, epochs, interest accumulators.

## Lens: Access Control

- Question: Can only authorized actors change privileged state, move treasury funds, upgrade code, pause, mint, burn, or configure risk parameters?
- Solidity invariant example: `assertEq(protocol.owner(), ghostExpectedOwner);`
- Applies to: ownable/admin systems, role-based access control, upgradeable proxies, governance executors, emergency roles.

## Lens: Solvency / Collateralization

- Question: Are liabilities always backed by assets or collateral at the required ratio after any reachable sequence?
- Solidity invariant example: `assertGe(collateralValue(user), protocol.debtOf(user) * MIN_CR / 1e18);`
- Applies to: lending, stablecoins, margin systems, derivatives, vault strategies, bridges with minted claims.

## Lens: Round Trip

- Question: Does an enter-then-exit flow return the user to the expected state after fees, rounding, and time effects?
- Solidity invariant example: `assertApproxEqAbs(asset.balanceOf(user), ghostStartBalance - ghostExpectedFees, 1);`
- Applies to: deposit/withdraw, mint/redeem, stake/unstake, wrap/unwrap, swap A->B->A, bridge out/back.

## Lens: State-Machine Legality

- Question: Can the contract enter an impossible status or skip required transitions?
- Solidity invariant example: `assertTrue(order.state() == OPEN || order.state() == FILLED || order.state() == CANCELLED);`
- Applies to: auctions, orders, liquidations, games, vesting, proposals, settlement workflows.

## Lens: Arithmetic Bounds / In-Domain Safety

- Question: Do calculations remain inside expected numeric domains without overflow, underflow, truncation abuse, or invalid precision scaling?
- Solidity invariant example: `assertLe(protocol.exchangeRate(), MAX_REASONABLE_EXCHANGE_RATE);`
- Applies to: fixed-point math, AMMs, oracle scaling, share math, interest, fee math, token decimal conversions.

## Lens: Idempotency / Replay

- Question: Does repeating a finalize, claim, settle, bridge, or execute action fail safely or produce no additional effect?
- Solidity invariant example: `assertLe(ghostClaimed[user], rewards.maxClaimable(user));`
- Applies to: claims, withdrawals, permit-like flows, bridge messages, settlement, fulfillment callbacks, reward distribution.

## Lens: Differential / Reference Model

- Question: Does the implementation match a simple model, previous implementation, library calculation, or specification for the same inputs?
- Solidity invariant example: `assertEq(protocol.quote(amount), referenceModel.quote(amount));`
- Applies to: pricing math, token accounting, order matching, AMMs, codecs, merkle proofs, fixed-point libraries.

## Lens: Pause / Emergency

- Question: During pause, shutdown, circuit breaker, or emergency mode, are only the intended safe actions reachable?
- Solidity invariant example: `assertTrue(!protocol.paused() || onlyEmergencyExitSucceeded());`
- Applies to: pausable systems, emergency withdrawals, kill switches, guardians, circuit breakers, rate-limiters.

## Lens: Oracle / Time Freshness

- Question: Are price, rate, epoch, and timestamp-dependent decisions impossible with stale, future, or inconsistent oracle data?
- Solidity invariant example: `assertLe(block.timestamp - oracle.updatedAt(), MAX_STALENESS);`
- Applies to: lending, liquidations, stablecoins, AMMs with TWAP, derivatives, keeper-triggered settlement.

## Lens: Fee / Rounding Direction

- Question: Are fees, dust, and rounding always biased according to the intended party and never accumulative enough to drain value?
- Solidity invariant example: `assertLe(ghostRoundingLoss[user], MAX_ROUNDING_LOSS);`
- Applies to: vault shares, swaps, lending interest, streaming payments, reward splitting, token decimal conversions.
