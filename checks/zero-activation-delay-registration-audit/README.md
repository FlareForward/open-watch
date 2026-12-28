# Zero Activation Delay Registration Audit

## What it catches

This check finds privileged registries where a newly registered prover, attestor, validator, oracle, guardian, signer, relayer, keeper, committee member, verifier, enclave, or trusted instance can become usable with no delay. It pairs zero-valued activation settings with registry context and highlights register-then-consume flows that lack a timestamp or block gate.

### Methodology

Enumerate privileged registries and their timing parameters. Look for explicit zero assignments, unset defaults, and setters that accept zero. Trace registration into verification, checkpoint, processing, release, execution, or consumption. Treat the design as protected only when a nonzero delay is enforced, activation requires a later transaction, same-block use is rejected, or a challenge flow cannot be bypassed atomically.

## How to run

```sh
python3 checks/zero-activation-delay-registration-audit/check.py <path-to-solidity-folder>
```

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check scans one source tree lexically. It cannot prove that downstream fund release or message processing is atomic across multiple contracts. Confirm the full registration, verification, checkpoint, message-processing, and asset-release trace by hand.

## Source

Public Taiko bridge analysis dated 2026-06-21: https://www.darknavy.org/web3/exploits/taiko-bridge-source-signal-proof-forgery/
