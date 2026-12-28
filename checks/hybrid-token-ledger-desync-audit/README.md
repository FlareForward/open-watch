# Hybrid Token Ledger Desync Audit

## What it catches

This check finds externally reachable paths that change a fungible balance ledger without completely reconciling token-owner, owned-set, and owned-index ledgers. It also reports ownership-gated fungible changes, recycled token IDs with stale ownership state, and token-ID mutations that omit fungible reconciliation.

## How to run

```sh
python3 checks/hybrid-token-ledger-desync-audit/check.py <path-to-solidity-folder>
```

The `--solc-version` and `--include-none` flags are accepted for compatibility, but the public reader does not invoke a compiler.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The reader uses standard-library source structure rather than compiler intermediate data. Complex inheritance, generated code, assembly, indirect calls, threshold math hidden in libraries, and runtime dispatch need manual review. The selftest replaces compiler-backed cells with static checks over the six local fixtures.

## Source

This rule is an original structural check; no single public write-up is its source.
