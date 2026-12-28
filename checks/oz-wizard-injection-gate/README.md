# Contracts Wizard injection check

## What it catches

This read-only check scans `package.json`, `package-lock.json`, `pnpm-lock.yaml`, and `yarn.lock` for OpenZeppelin Contracts Wizard packages below version 0.10.9. It also scans JavaScript, TypeScript, Solidity, JSON, and Markdown scaffold files for Wizard markers followed by identifier-like values containing shell or JavaScript metacharacters. Dependency findings are high severity and scaffold findings are medium severity.

## How to run

```sh
python3 checks/oz-wizard-injection-gate/check.py <path-to-repository>
```

The `scan <path>` positional form is accepted for compatibility. The check observes only and exits `0` when scanning completed, even when findings are present.

## How to read the output

- `review` means the check found something a person must read.
- `clean` means the check examined its subject and found nothing.
- Any other document `status` explains why the check could not run; it is not a clean result and never an all-clear.
- Every finding has `verdict: "review"`. Its `why` sentence says what matched, and its `basis` sentence says whether the check used a text pattern, parsed code structure, or a published version match.

## What it does not catch

The scanner does not install dependencies, execute generated scaffold, parse JavaScript, or prove that a matched metacharacter is exploitable. The lockfile readers cover the common package layouts recognized by the original check and are not full YAML parsers. Generated files above one megabyte and files under dependency or build-output folders are skipped.

GitHub advisory GHSA-4x76-22x2-rx8v identifies 0.10.9 as the first patched `@openzeppelin/wizard` version.

## Source

Source: [CVE-2026-48054 record](https://nvd.nist.gov/vuln/detail/CVE-2026-48054) and [GitHub advisory GHSA-4x76-22x2-rx8v](https://github.com/advisories/GHSA-4x76-22x2-rx8v).
