# Solady and OpenZeppelin fix fingerprint check

## What it catches

This read-only check fingerprints vendored Solidity source for selected unreleased Solady and OpenZeppelin Contracts fixes involving dirty address bits, stale bytes, LazyShuffler growth checks, TStack clearing, dynamic array and buffer data advisories, and address sorting. It reports an unfixed library copy more strongly when user code contains the matching regression-test trigger shape.

## How to run

From the Open Watch repository root, run:

```sh
python3 checks/solady-oz-unreleased-dirty-bits-fix-pin-audit/check.py <path-to-solidity-folder>
```

JSON is the default. `--json` is accepted as a no-op, `--human` prints the text report, and `--enforce` exits 1 when a high finding or error is present. The command does not use the network or change the target.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

- Dependencies that are not present as Solidity source in the scanned tree.
- Generated sources that are not checked into the target.
- Runtime-loaded libraries or remappings that point outside the target.
- Every alias, wrapper, or data flow into an affected call.
- Proof that a medium finding is exploitable.
- Issues outside the specific upstream commits in the evidence record.

## Source

Source: [EVIDENCE.md](EVIDENCE.md), which records the upstream changes and the changed lines used by each rule, including the [address-set fix](https://github.com/Vectorized/solady/commit/314012eac79efa8246e22db02eaf27a2a59dba87).
