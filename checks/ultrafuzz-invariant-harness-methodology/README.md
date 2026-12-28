# Ultrafuzz Invariant Harness Methodology

## What it catches

This methodology turns a Solidity target into a structured Echidna or Medusa invariant harness. The included check produces a coverage worksheet for every property lens in `references/property-lens-catalog.md`, based only on harness function names and comments.

### Output standard

A harness plan names target contracts and trust boundaries, shared setup, actors and handlers, ghost variables, properties grouped by lens, exploration strategies, and a review procedure for every failing sequence.

### Phase 1: Setup

Build a shared fixture before writing invariants. Define deployments, initialization, actors, handlers, mocks, bounded inputs, and known-good initial state. Mirror deposits, withdrawals, debt, shares, collateral, fees, and totals with ghost variables that update only after successful calls. Keep Echidna and Medusa wrappers thin and make both inherit the same setup.

### Phase 2: Properties

Walk every lens in the property catalog. For each applicable lens, write a human statement, Solidity assertion, required ghost state, required actors or handlers, and any rounding or staleness tolerance. Cover each critical asset balance, privileged role, and externally visible state machine.

### Phase 3: Strategies

Choose exploration strategies from `references/named-strategies.md`: parametric flows, round trips, bounded actors, ghost tracking, time warps, reentrancy callbacks, donation setup, selector weighting, and boundary amounts. Keep each handler focused on one user action and record why each bound exists.

### Phase 4: Review

Minimize every failing sequence, then classify it as a target bug, harness bug, mock mismatch, invalid initial state, overly strict property, or tool limitation. Confirm production reachability and ghost-state accuracy. A report includes the invariant, minimal sequence, root cause, and impact. Fuzzer output alone is not a finding.

## How to run

```sh
python3 checks/ultrafuzz-invariant-harness-methodology/check.py <path-to-harness-folder>
```

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The worksheet does not run a fuzzer, compile Solidity, judge whether a property is correct, or prove that a lens is fully covered. Configuration files mark adjacent Solidity as harness source, but meaningful property names and comments still determine lens coverage.

## Source

Monad's public Ultrafuzz announcement, dated 2026-06-18: https://blog.monad.xyz/blog/ultrafuzz. The methodology does not depend on the Ultrafuzz runtime.
