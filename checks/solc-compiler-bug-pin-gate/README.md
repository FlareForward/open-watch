# solc Compiler Bug Pin Gate

## What it catches

This offline check resolves exact Solidity compiler pins and relevant settings from Foundry, Hardhat, version files, and exact pragmas, then compares them with the vendored `data/solc-bugs-20261120.json` snapshot. It applies introduced/fixed version bounds, compiler-setting conditions, confirmed-release boundaries, and handoffs to source-level checks for selected bugs.

## How to run

```sh
python3 checks/solc-compiler-bug-pin-gate/check.py <repository-folder-or-project-file>
```

JSON is the default. `--json` keeps the explicit machine-readable form, `--human` prints the detailed text report, and `--enforce` exits 1 for a confirmed medium-or-higher finding or a named input/snapshot error. Without `--enforce`, every JSON result exits 0 for aggregate-runner compatibility.

The separate `snapshot_freshness.py` maintenance command can reach the network and is never run by the self-test. Detection itself is static, offline, and does not execute project configuration.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

Version and configuration matching does not prove that a bug's source or IR trigger is present, reachable, or exploitable. Static Hardhat parsing does not execute computed configuration. Ranged pragmas are not exact pins. Monorepo overrides, wrappers, imports, and omitted EVM settings can require manual confirmation, and the dated snapshot is not an exhaustive statement about future compiler releases.

## Source

The vendored snapshot records facts from Solidity's public compiler bug list, https://docs.soliditylang.org/en/latest/bugs.html, and links to every entry. The facts were fetched on 2026-11-20 through the confirmed 0.8.39 release ceiling.
