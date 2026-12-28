# Delegatecall-only actions direct-call check

## What it catches

This read-only check finds public or external functions in proxy-action helper contracts that forward to manager-like targets but lack a visible direct-call identity guard. A direct call can change the immediate caller observed downstream and assign authority to the helper contract rather than the intended proxy principal.

## How to run

```sh
python3 checks/delegatecall-only-actions-direct-call-audit/check.py <path-to-solidity-folder>
```

JSON is the default. `--json` is accepted as a no-op, `--human` prints the text report, and `--enforce` exits nonzero on high, critical, or error diagnostics.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.
- Functions that match the forwarding shape but have a recognized direct-call guard are listed under `cleared`, not `findings`. Each cleared row has a `why` sentence and no `verdict`.

## What it does not catch

- Runtime intent that is not visible in names, comments, inheritance, modifiers, or forwarding structure.
- Authorization enforced only in an external target or dynamically selected implementation.
- Complete call-graph, storage, or deployment analysis.
- Validation against a complete deployed application. The self-test uses shaped fixtures only.

## Source

Source: [OpenZeppelin UUPS proxy safeguards](https://docs.openzeppelin.com/contracts/5.x/api/proxy#UUPSUpgradeable-onlyProxy--).
