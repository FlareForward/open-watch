# OWASP Smart Contract Top 10 2026 Coverage Gate

## What it catches

This check emits one `categories` row for each OWASP Smart Contract Top 10 2026 category. It uses lightweight source heuristics for business-logic guard gaps, access control, reentrancy ordering, and proxy initialization or upgrade authorization, with hard failures limited to SC02 and SC10.

## How to run

```sh
python3 checks/owasp-sc-top10-2026-coverage-gate/check.py <solidity-repository-folder>
```

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.
- `categories` always contains all ten coverage rows. `findings` contains only category rows marked `review`; a row is `clean` only when it holds no signal. Rows marked `clean` are copied to `cleared` with a `why` sentence and no `verdict`, and are not counted as findings. `gate_blocking` says whether a row makes the exit code nonzero; only SC02 and SC10 can.

## What it does not catch

This is a coverage checklist, not a full audit. It does not replace deeper access-control, oracle, arithmetic, reentrancy, or upgrade review, and it does not prove exploitability. The two fixture folders contain one upgradeable shape that fires the proxy category and one plain contract that does not.

## Source

Source: the bundled [summary](reference/owasp-sc-top10-2026.md) and the [OWASP Smart Contract Top 10 2026](https://scs.owasp.org/sctop10/).
