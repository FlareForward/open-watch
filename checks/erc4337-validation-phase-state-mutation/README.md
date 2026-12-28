# ERC-4337 Validation Phase State Mutation

## What it catches

This check follows `validateUserOp` and `validatePaymasterUserOp` through internal helpers and modifiers. It reports validation-reachable token approvals, token value movement, allowance or approval storage writes, and low-level calls whose targets derive from user-operation fields. These effects can turn a validation preflight into persistent authority or value movement.

## How to run

```sh
python3 checks/erc4337-validation-phase-state-mutation/check.py <path-to-solidity-folder>
```

Use `--report <path>` to write the JSON to exactly that path.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check deliberately does not flag every storage write. Nonce and signature bookkeeping, canonical prefunding, EntryPoint deposits and stakes, execution-only approvals, and static reads are outside this focused predicate. It is lexical, does not compile Solidity, and does not prove full ERC-7562 compliance.

## Source

ERC-4337: https://eips.ethereum.org/EIPS/eip-4337. ERC-7562: https://eips.ethereum.org/EIPS/eip-7562.
