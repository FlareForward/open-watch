# OWASP Smart Contract Top 10: 2026 Reference

Source: https://scs.owasp.org/sctop10/ (OWASP Smart Contract Security project, Creative Commons Attribution-ShareAlike 4.0)

Snapshot taken: 2026-06-25

Two changes in the 2026 list matter for Solidity work:

- SC02 Business Logic Vulnerabilities moved up to rank 2.
- SC10 Proxy & Upgradeability Vulnerabilities is new in the 2026 list.

## Ranked list and where this repository covers each row

| Rank | ID | Category | Coverage in this repository |
| --- | --- | --- | --- |
| 1 | SC01 | Access Control Vulnerabilities | Advisory heuristic here; `access-control-missing-detector` and Slither for depth. |
| 2 | SC02 | Business Logic Vulnerabilities | Hard gate here for high-confidence business-logic gaps; the vault, rounding and paired-path checks for depth. |
| 3 | SC03 | Price Oracle Manipulation | `spot-price-as-oracle-audit`, `oracle-report-future-timestamp-bound-audit`, `oracle-quorum-and-collateral-depth-audit`. |
| 4 | SC04 | Flash-Loan-Facilitated Attacks | `erc4626-vault-inflation-audit`, `cap-bypassed-by-donation-audit`, Slither; this gate does not model attack capital. |
| 5 | SC05 | Lack of Input Validation | Advisory heuristic here; Slither for depth. |
| 6 | SC06 | Unchecked External Calls | Advisory heuristic here; Slither for depth. |
| 7 | SC07 | Arithmetic Errors | `dimensional-analysis-unit-mismatch-audit`, `exact-output-inverse-rounding-audit`, `sign-flip-cast-direction-reversal-audit`. |
| 8 | SC08 | Reentrancy Attacks | Heuristic state-write-after-external-call scan here, plus Slither. |
| 9 | SC09 | Integer Overflow and Underflow | Compiler version and unchecked-block review, plus Slither. |
| 10 | SC10 | Proxy & Upgradeability Vulnerabilities | Hard gate here for UUPS and initializer safety; `delegatecall-only-actions-direct-call-audit` and the deployed-contract key check. |

## How to read the gate

This reference anchors coverage. It is not detector guidance from OWASP. For SC02 and SC10, where detector guidance is sparse, this check adds lightweight heuristics for proxy and business-logic review. The compiler-bug checks in this repository cover the compiler side of SC09.
