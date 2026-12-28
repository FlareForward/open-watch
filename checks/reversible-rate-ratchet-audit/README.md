# Reversible Rate Ratchet Audit

## What it catches

This check uses parser-stage Solidity ASTs to find a rate-derived observation that is stored as a monotonic high-water value and whose old/new subtraction reaches accrual state, payout state, or an effect-call argument. It covers scalar, struct, mapping, and array storage; larger-value helper calls and ternaries; guarded assignments; local snapshots; direct internal dataflow; and resolved effect sinks.

## How to run

```sh
python3 checks/reversible-rate-ratchet-audit/check.py <solidity-file-or-folder>
```

Add `--enforce` to exit 1 for findings or any scan error. Without `--enforce`, every JSON result exits 0 so it can be consumed by the aggregate runner.

The check needs a local solc. It looks first at `OPENWATCH_SOLC`, then on `PATH`, then in solc-select artifacts, the home svm folder, and the macOS Foundry svm folder. Set `OPENWATCH_SOLC` to one executable or a folder of solc binaries to use only that location.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The check does not prove holder control, reversibility, economic impact, deployed reachability, or behavior hidden in imports, assembly, callbacks, complex aliases, and proxy wiring. Compiler fallback may temporarily relax a same-line pragma only for parsing, while preserving line numbers and never changing the target. It reads Foundry remappings and common project include folders, but an import that still cannot be resolved makes the file an error, never clean. SourceUnit-level free function resolution, callee parameters, and calls to `require`, `assert`, `revert` are handled structurally, but an imported free-function payout can remain invisible. Unary `++` writes are increment-only; unary `--` writes are decreasing. `delete` resets are decreasing writers, including through a resolved direct storage pointer, and overwriting a parent record can affect nested paths. Conservative unresolved calls and generalized mapping paths can produce false alarms as well as misses; library storage-parameter writes remain invisible. The seeded `fixtures/seeded/YieldVault.sol` is an original reconstruction from the Pashov Pare M-01 report prose; it is not the real Pare source.

## Source

The rule is an original Open Watch structural implementation informed by the M-01 finding in the public Pashov Audit Group report on Pare, https://github.com/pashov/audits, and generalized to related monotonic rate accounting flows.
