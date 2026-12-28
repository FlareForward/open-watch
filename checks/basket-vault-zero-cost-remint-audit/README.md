# Basket Vault Zero-Cost Remint Audit

## What it catches

This check finds basket and index vault issuance paths where each required asset contribution can round down to zero while the path still mints full shares. It looks for proportional contribution math, transfers of the computed amounts, share issuance, and the absence of a positive-amount, minimum-supply, minimum-backing, or solvency guard.

## How to run

```sh
python3 checks/basket-vault-zero-cost-remint-audit/check.py <path-to-solidity-folder>
```

The existing `--repo <path>` form also remains available.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

This is a source-level prefilter. It does not prove that supply or backing can reach the required low state, and it does not model initialization, shutdown controls, redemption reachability, or runtime solvency. Review the full issuance and redemption flow before assigning impact.

## Source

Source: [Public analysis of the proportional round-to-zero pattern](https://www.darknavy.org/web3/exploits/thetanuts-legacy-index-vault-zero-cost-remint/).
