# Cosmos EVM balance underflow incident

This note records the public incident facts used by `DEBIT_GUARDED_ON_A_DIFFERENT_LEDGER`. The check draws the pattern of validating one balance view and then debiting another view without an equivalent underflow guard.

## Advisory

- Advisory: `GHSA-7g4w-cg88-2cq2`
- Public advisory: https://github.com/cosmos/evm/security/advisories/GHSA-7g4w-cg88-2cq2
- Severity: CRITICAL
- Published: `2026-08-28T14:01:52Z`
- CVE: none assigned; `cve_id` is null
- Affected package: go / `github.com/cosmos/evm`
- Vulnerable version range: `< 0.6.2, >= 0.7.0 < 0.7.2`
- Patched versions: `>= 0.6.2, >= 0.7.2`

The advisory is repository-scoped on `cosmos/evm`, not globally published. The GitHub global advisories endpoint `/advisories/GHSA-7g4w-cg88-2cq2` returns HTTP 404, while the record is available at `/repos/cosmos/evm/security-advisories/GHSA-7g4w-cg88-2cq2`. The repository-scoped location explains the global-route 404.

The vulnerable post-delegation write-back could subtract a delegated amount from a smaller StateDB spendable balance and wrap the unchecked result. The patch added an underflow guard to that StateDB debit. The main fix was `cosmos/evm` PR #1176, with backports in #1253 for v0.6.2 and #1254 for v0.7.2.

## Official post-mortem timeline

The public post-mortem is available at https://github.com/cosmos/security/blob/main/communications/cosmos_evm_GHSA-7g4w-cg88-2cq2_post_mortem.md.

- Reported through the HackerOne bug bounty: 2026-04-25
- v0.6.2 and v0.7.2 published: 2026-08-19 at 23:01:27 and 23:01:54
- Exploited between: 2026-08-20 19:06 UTC and 2026-08-25 15:20 UTC
- Scale: six networks were exploited
- MANTRA: 2026-08-20 19:06:00 UTC
- TAC: 2026-08-22 19:46:37 UTC
- KiiChain: 2026-08-22 approximately 21:00-22:50 UTC

## Loss record

The official post-mortem reports an approximately USD 5.72M combined loss, composed of approximately USD 2.87M in assets on decentralized exchanges and an estimated USD 2.85M sold on centralized exchanges. It does not provide per-chain dollar losses.

Press coverage also circulated nominal or token-face figures including Mantra $3.6M, KiiChain approximately $9.7M, TAC $7.5M, and Nesa $50M. Those figures are excluded from the check's incident anchor because they are not in the official post-mortem and conflict with its approximately USD 5.72M realized-loss total.

The post-mortem gives aggregated seized assets as `2,613,674.48 USDT`, `114.129045 ETH`, `93.78 TON`, `1.393618 USDC`, and `98.87 OSMO`.
