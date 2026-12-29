# Credits

This page credits people and projects behind Open Watch and identifies related tools maintained independently. The installer fetches optional copyleft tools from their original sources.

## Contributors and technology partners

[Open Watch contributors](https://github.com/FlareForward/open-watch/graphs/contributors) are the people behind changes to this repository. We name technology partners here only with their agreement.

## Independent projects

These projects are maintained separately. Open Watch links to them for further reading. It does not bundle their code, and a listing does not imply a partnership or endorsement.

| Project | What you can check | Credit and license |
| --- | --- | --- |
| [fassets-verify](https://github.com/Hugegreencandle/fassets-verify) | Compare FXRP accounting on Flare with reserves on the XRP Ledger. | Kairo Vault Technologies, [ISC declared in package metadata](https://github.com/Hugegreencandle/fassets-verify/blob/a765273bd56e248062ee7ed7a41e9348ce0b4b37/package.json) |
| [xrpl-account-checkup](https://github.com/Hugegreencandle/xrpl-account-checkup) | See who can act on an XRP Ledger account and which objects reserve XRP. | Kairo Vault Technologies G.K., [MIT](https://github.com/Hugegreencandle/xrpl-account-checkup/blob/f1b840bcbae27ed8dc4a3bb6e753364eca2c5f49/LICENSE) |
| [hook-repro](https://github.com/Hugegreencandle/hook-repro) | Compare a Xahau Hook installed on the ledger with a build from reviewed source. | Dane Brown, [MIT](https://github.com/Hugegreencandle/hook-repro/blob/e84b9127c7064f497026f262b6b83c3a9f206057/LICENSE) |

Visit [Hugegreencandle on GitHub](https://github.com/Hugegreencandle) for the original projects and updates.

## Tools, languages, and libraries

- **Python**: the language and standard library used by the runner and checks. Link: <https://github.com/python/cpython>. License: the Python Software Foundation License.
- **Slither**: a Solidity analysis tool used by checks that need compiler structure and data flow. Link: <https://github.com/crytic/slither>. License: AGPL-3.0; fetched by the user's machine, never copied here.
- **Solidity compiler**: the compiler used by checks that need to parse Solidity with an exact version. Link: <https://github.com/argotorg/solidity>. License: GPL-3.0; fetched by the user's machine, never copied here.
- **solc-select**: the installer used to place selected Solidity compiler versions in the optional tool environment. Link: <https://github.com/crytic/solc-select>. License: AGPL-3.0; fetched by the user's machine, never copied here.
- **svm**: one of the compiler stores that compiler-backed checks know how to read. Link: <https://github.com/alloy-rs/svm-rs>. License: Apache-2.0.
- **Foundry**: a Solidity tool suite whose projects, tests, compiler settings, and release behavior are read by several checks. Link: <https://github.com/foundry-rs/foundry>. License: Apache-2.0 or MIT, at the user's choice.
- **Hardhat**: a Solidity development tool whose compiler settings are read by the compiler pin check. Link: <https://github.com/NomicFoundation/hardhat>. License: MIT.
- **Vyper**: a contract language whose exact compiler pins are checked against its advisories. Link: <https://github.com/vyperlang/vyper>. License: Apache-2.0.
- **Echidna**: an invariant testing tool whose harness conventions are covered by the invariant harness methodology. Link: <https://github.com/crytic/echidna>. License: AGPL-3.0.
- **Medusa**: an invariant testing tool whose harness conventions are covered by the invariant harness methodology. Link: <https://github.com/crytic/medusa>. License: AGPL-3.0.
- **OpenZeppelin Contracts**: a Solidity library whose patterns, fixes, and documentation inform several checks. Link: <https://github.com/OpenZeppelin/openzeppelin-contracts>. License: MIT.
- **zeppelinOS**: the earlier OpenZeppelin proxy system whose legacy implementation and administrator slots are recognized by the deployed-contract key check. Link: <https://github.com/OpenZeppelin/openzeppelin-sdk>. License: MIT.
- **Solady**: a Solidity library whose selected upstream fixes are fingerprinted by one check. Link: <https://github.com/Vectorized/solady>. License: MIT.

## Public chain data services

- **PublicNode**: the public Ethereum remote procedure call endpoint configured for deployed-contract checks. Link: <https://ethereum-rpc.publicnode.com>. License: no software is copied; access is governed by the provider's service terms.
- **Blockscout**: the public Ethereum, Base, and Arbitrum explorer interfaces configured for verified source lookups. Link: <https://eth.blockscout.com/api>. License: no software is copied; access is governed by the provider's service terms.
- **Flare network services**: the public Flare, Songbird, and Coston2 remote procedure call and explorer interfaces configured for deployed-contract checks. Link: <https://flare-api.flare.network/ext/C/rpc>. License: no software is copied; access is governed by the provider's service terms.
- **Base public remote procedure call service**: the public Base endpoint configured for deployed-contract checks. Link: <https://mainnet.base.org>. License: no software is copied; access is governed by the provider's service terms.
- **Arbitrum public remote procedure call service**: the public Arbitrum endpoint configured for deployed-contract checks. Link: <https://arb1.arbitrum.io/rpc>. License: no software is copied; access is governed by the provider's service terms.

## Standards and public documentation

- **EIP-1153**: the transient storage standard used to explain the transient and persistent store collision pattern. Link: see the `solc-tstore-sstore-collision-audit` README. License: CC0 1.0, a public domain dedication.
- **EIP-1167**: the minimal proxy standard named by a Vyper advisory record. Link: see the `vyper-compiler-bug-pin-gate` README. License: CC0 1.0, a public domain dedication.
- **EIP-191**: the signed data standard named by the reserved signature fields of a receipt. Link: <https://eips.ethereum.org/EIPS/eip-191>. License: CC0 1.0, a public domain dedication.
- **EIP-1967**: the proxy storage slot standard used by the deployed-contract key check. Link: see the key-check source. License: CC0 1.0, a public domain dedication.
- **EIP-2612**: the permit standard used by the permit signature check. Link: <https://eips.ethereum.org/EIPS/eip-2612>. License: CC0 1.0, a public domain dedication.
- **EIP-2771**: the trusted forwarder standard used by the sender identity check. Link: <https://eips.ethereum.org/EIPS/eip-2771>. License: CC0 1.0, a public domain dedication.
- **EIP-4337**: the account abstraction standard used by the validation phase and delegation checks. Link: <https://eips.ethereum.org/EIPS/eip-4337>. License: CC0 1.0, a public domain dedication.
- **EIP-4626**: the tokenized vault standard used by the vault, redemption, donation, and rate checks. Link: <https://eips.ethereum.org/EIPS/eip-4626>. License: CC0 1.0, a public domain dedication.
- **EIP-712**: the typed structured data standard used by the cross-chain message check. Link: <https://eips.ethereum.org/EIPS/eip-712>. License: CC0 1.0, a public domain dedication.
- **EIP-7201**: the namespaced storage standard referenced by the delegation check. Link: see the `eip7702-delegation-audit` README. License: CC0 1.0, a public domain dedication.
- **EIP-7562**: the account validation rules referenced by the validation phase check. Link: <https://eips.ethereum.org/EIPS/eip-7562>. License: CC0 1.0, a public domain dedication.
- **EIP-7702**: the delegated account standard used by the delegation check. Link: <https://eips.ethereum.org/EIPS/eip-7702>. License: CC0 1.0, a public domain dedication.
- **EIP-7821**: the minimal batch executor standard referenced by the delegation check. Link: see the `eip7702-delegation-audit` README. License: CC0 1.0, a public domain dedication.
- **Chainlink data feeds documentation**: oracle guidance used by the oracle quorum and collateral depth check. Link: <https://docs.chain.link/data-feeds>. License: no reuse license is stated on the linked page.
- **Compound v2 documentation**: collateral factor guidance used by the oracle quorum and collateral depth check. Link: <https://docs.compound.finance/v2/comptroller/>. License: no reuse license is stated on the linked page.
- **OpenZeppelin Contracts documentation**: access control, proxy, signature, safe cast, vault, upgrade, delegation, and storage guidance used by several checks. Link: <https://docs.openzeppelin.com/contracts/5.x/erc4626>. License: published by the OpenZeppelin project; no separate reuse license is stated on the linked page.
- **OpenZeppelin UUPS proxy safeguards**: the direct-call guard reference used by the proxy action check. Link: <https://docs.openzeppelin.com/contracts/5.x/api/proxy#UUPSUpgradeable-onlyProxy-->. License: published by the OpenZeppelin project; no separate reuse license is stated on the linked page.
- **OpenZeppelin SafeCast documentation**: the checked conversion reference used by the solvency valuation check. Link: <https://docs.openzeppelin.com/contracts/5.x/api/utils#SafeCast>. License: published by the OpenZeppelin project; no separate reuse license is stated on the linked page.
- **OpenZeppelin cryptography documentation**: the signature recovery reference used by the permit check. Link: <https://docs.openzeppelin.com/contracts/5.x/api/utils/cryptography>. License: published by the OpenZeppelin project; no separate reuse license is stated on the linked page.
- **OpenZeppelin upgradeable contract guidance**: the initialization reference used by the NFT sale lifecycle check. Link: <https://docs.openzeppelin.com/upgrades-plugins/writing-upgradeable>. License: published by the OpenZeppelin project; no separate reuse license is stated on the linked page.
- **Solidity documentation**: packed encoding, explicit conversion, loop, and compiler safety guidance used by source checks. Link: <https://docs.soliditylang.org/en/latest/security-considerations.html#gas-limit-and-loops>. License: GPL-3.0; linked, not copied.
- **Solidity packed encoding warning**: the ambiguity warning used by the signed message encoding check. Link: <https://docs.soliditylang.org/en/latest/abi-spec.html#non-standard-packed-mode>. License: GPL-3.0; linked, not copied.
- **Solidity explicit conversion rules**: the conversion reference used by cast direction and solvency valuation checks. Link: <https://docs.soliditylang.org/en/latest/types.html#explicit-conversions>. License: GPL-3.0; linked, not copied.
- **Solidity compiler bug list**: the dated upstream source for the offline compiler bug snapshot and compiler bug checks. Link: <https://docs.soliditylang.org/en/latest/bugs.html>. License: GPL-3.0; linked, not copied.
- **Vyper documentation**: language and compiler behavior referenced by the Vyper pin check. Link: see the `vyper-compiler-bug-pin-gate` README. License: Apache-2.0.
- **Vyper security advisories**: the upstream source for the dated Vyper advisory snapshot. Link: <https://github.com/vyperlang/vyper/security/advisories>. License: Apache-2.0.
- **Uniswap documentation**: version 2 pair reserve behavior and version 4 hook behavior used by source checks. Link: <https://docs.uniswap.org/contracts/v4/concepts/hooks>. License: no reuse license is stated on the linked page.
- **Uniswap V2 Pair documentation**: the reserve update reference used by the pair balance and sync check. Link: <https://docs.uniswap.org/contracts/v2/reference/smart-contracts/pair#sync>. License: no reuse license is stated on the linked page.
- **Uniswap v4 periphery source**: action and delta settlement source used by the shared-delta check. Link: <https://github.com/Uniswap/v4-periphery>. License: MIT.
- **OWASP Smart Contract Top 10**: business logic and price oracle guidance used by several checks. Link: <https://owasp.org/www-project-smart-contract-top-10/>. License: Creative Commons Attribution-ShareAlike 4.0.
- **OWASP price oracle manipulation guidance**: the oracle risk document used by timestamp and spot-price checks. Link: <https://owasp.org/www-project-smart-contract-top-10/2025/en/src/SC02-price-oracle-manipulation.html>. License: Creative Commons Attribution-ShareAlike 4.0.
- **OWASP business logic guidance**: the logic error document used by paired-path and lifecycle checks. Link: <https://owasp.org/www-project-smart-contract-top-10/2025/en/src/SC03-logic-errors.html>. License: Creative Commons Attribution-ShareAlike 4.0.
- **OWASP Smart Contract Top 10 2026**: the category list used by the coverage gate. Link: <https://scs.owasp.org/sctop10/>. License: Creative Commons Attribution-ShareAlike 4.0.
- **SWC-105**: the unprotected withdrawal entry generalized by the missing access control check. Link: <https://swcregistry.io/docs/SWC-105/>. License: MIT.
- **SWC-112**: the untrusted delegate call entry refined by the delegate call destination check. Link: <https://swcregistry.io/docs/SWC-112/>. License: MIT.
- **SWC-121**: the signature replay entry used by the replay nonce check. Link: <https://swcregistry.io/docs/SWC-121/>. License: MIT.

## Upstream fixes, releases, and advisories

- **Solidity release server**: the public compiler release list read by the compiler-bug snapshot freshness script and the compiler downloads made by solc-select. Link: <https://binaries.soliditylang.org/>. License: no software is copied; the compiler binaries it serves are GPL-3.0 and are fetched by the user's machine.
- **GitHub security advisories API**: the public advisory source behind the dated Vyper advisory snapshot. Link: <https://docs.github.com/en/rest/security-advisories/global-advisories>. License: no software is copied; access is governed by GitHub's terms, and advisory text is Creative Commons Attribution 4.0.
- **Foundry 1.8.3 release notes**: the source for the corrected revert data matching behavior. Link: <https://github.com/foundry-rs/foundry/releases/tag/v1.8.3>. License: Apache-2.0 or MIT, at the user's choice.
- **Foundry 1.8.5 release notes**: the source for the changed `envOr` parse failure behavior. Link: <https://github.com/foundry-rs/foundry/releases/tag/v1.8.5>. License: Apache-2.0 or MIT, at the user's choice.
- **Foundry envOr parse-error fix**: the upstream change used to check the release note and affected behavior. Link: <https://github.com/foundry-rs/foundry/pull/16924>. License: Apache-2.0 or MIT, at the user's choice.
- **Solady address-set fix**: one upstream fix fingerprint used by the Solady and OpenZeppelin check. Link: <https://github.com/Vectorized/solady/commit/314012eac79efa8246e22db02eaf27a2a59dba87>. License: MIT.
- **Solidity compiler bug registry**: the upstream entries for the transient storage collision and memory byte deletion checks. Link: <https://github.com/argotorg/solidity/blob/develop/docs/bugs.json>. License: GPL-3.0; this repository records facts (identifiers, versions, links) from it and copies none of its text.
- **Solidity 0.8.37 release announcement**: the source for changed constant evaluation behavior. Link: <https://www.soliditylang.org/blog/2026/09/10/solidity-0.8.37-release-announcement/>. License: no reuse license is stated on the linked page.
- **GitHub advisory GHSA-29h2-jr22-frmh**: the advisory used by the encrypted handle access check. Link: <https://github.com/advisories/GHSA-29h2-jr22-frmh>. License: Creative Commons Attribution 4.0.
- **CVE-2026-48054 record**: the public vulnerability record used by the Contracts Wizard injection gate. Link: <https://nvd.nist.gov/vuln/detail/CVE-2026-48054>. License: United States government public information terms.
- **Elements cache-key binding fix**: the upstream fix used by the verification cache key check. Link: <https://github.com/ElementsProject/elements/commit/c26d719c29a40da280a825b25657e9c3d8bc7d99>. License: MIT.

## Research and public incident reports

- **Trail of Bits dimensional analysis article**: the public method used by the unit mismatch check. Link: <https://blog.trailofbits.com/2026/03/24/spotting-issues-in-defi-with-dimensional-analysis/>. License: no reuse license is stated on the linked page.
- **Trail of Bits Uniswap v4 hooks article**: the public guidance used by the Uniswap v4 hook check. Link: <https://blog.trailofbits.com/2026/07/30/building-secure-uniswap-v4-hooks/>. License: no reuse license is stated on the linked page.
- **EventSpec paper**: research used by the event and state divergence check. Link: <https://arxiv.org/abs/2609.07865>. License: the paper's distribution license is stated on the linked record.
- **BlockSec January 2026 incident review**: the public report used by the approval-holder arbitrary call check. Link: <https://blocksec.com/blog/newsletter-january-2026>. License: no reuse license is stated on the linked page.
- **BlockSec Phalcon Wanchain Cardano-BNB incident analysis**: the public incident account used by the signed message encoding check. Link: see the check README. License: no reuse license is stated in the check README.
- **Crypto Times Aztec Connect incident analysis**: the public report used by the proof and settlement cardinality check. Link: <https://www.cryptotimes.io/2026/06/15/slowmist-details-root-cause-of-2-19m-aztec-connect-exploit/>. License: no reuse license is stated on the linked page.
- **Crypto Times Little Boy Plus incident analysis**: one public report used by the transfer-hook reserve check. Link: <https://www.cryptotimes.io/2026/06/18/little-boy-plus-loses-377k-after-exploit-targets-minting-bug/>. License: no reuse license is stated on the linked page.
- **SlowMist Hacked Little Boy Plus entry**: one public incident source used by the transfer-hook reserve check. Link: <https://hacked.slowmist.io/>. License: no reuse license is stated on the linked page.
- **SlowMist Hacked SpiralHookV2 entry**: the public incident source used by the shared-invariant identity guard check. Link: <https://hacked.slowmist.io/>. License: no reuse license is stated on the linked page.
- **SlowMist Hacked USM stablecoin entry**: the public incident source used by the split-invariant redemption check. Link: <https://hacked.slowmist.io/>. License: no reuse license is stated on the linked page.
- **SlowMist Hacked Lixir Finance entry**: the public incident source used by the permit signature check. Link: <https://hacked.slowmist.io/>. License: no reuse license is stated on the linked page.
- **SigIntZero Harmony receipt replay analysis**: the public report used by the quorum-over-candidate-set check. Link: <https://sigintzero.com/blog/harmony-4b-one-cross-shard-receipt-replay>. License: no reuse license is stated on the linked page.
- **Verichains Harmony receipt replay analysis**: the public report used by the quorum-over-candidate-set check. Link: <https://blog.verichains.io/p/harmony-cross-shard-receipt-replay>. License: no reuse license is stated on the linked page.
- **rekt.news Harmony account**: the public incident account used by the replay key binding check. Link: <https://rekt.news/harmony-rekt2>. License: no reuse license is stated on the linked page.
- **Dark Navy Aztec analysis**: the public report used by the proof-success custody binding check. Link: <https://www.darknavy.org/web3/exploits/aztec-private-rollup-bridge-escape-hatch-claim-proof-drain/>. License: no reuse license is stated on the linked page.
- **QuillAudits Harmony receipt replay analysis**: the public report used by the replay key and quorum checks. Link: <https://www.quillaudits.com/blog/hack-analysis/harmony-receipt-replay-exploit>. License: no reuse license is stated on the linked page.
- **Crypto Training BeatXSwap analysis**: the public report used by the self-referential slippage check. Link: <https://crypto.training/hacks/2026-09-beatxswapvestingoracle/>. License: no reuse license is stated on the linked page.
- **Taiko Labs security incident postmortem**: the public postmortem used by the bridge proof completeness check. Link: <https://www.paragraph.com/@taiko-labs/taiko-security-incident-a-postmortem-and-next-steps>. License: no reuse license is stated on the linked page.
- **Dark Navy Taiko bridge analysis**: the public report used by the activation delay check. Link: <https://www.darknavy.org/web3/exploits/taiko-bridge-source-signal-proof-forgery/>. License: no reuse license is stated on the linked page.
- **Dark Navy Thetanuts analysis**: the public report used by the basket vault remint check. Link: <https://www.darknavy.org/web3/exploits/thetanuts-legacy-index-vault-zero-cost-remint/>. License: no reuse license is stated on the linked page.
- **Balancer governance incident account**: the public report used by the inverse rounding check. Link: <https://forum.balancer.fi/t/bip-930-distribution-of-recovered-funds-from-balancer-v1-august-31st-2026-exploit/7111>. License: no reuse license is stated on the linked page.
- **DeFiHackLabs pull request 1253**: the public incident shape used by the polymorphic parameter check. Link: <https://github.com/SunWeb3Sec/DeFiHackLabs/pull/1253>. License: Apache-2.0.
- **Syscoin bridge postmortem**: the public report used by the canonicalization mismatch check. Link: <https://syscoin.org/news/technical-postmortem-syscoin-bridge-incident-recovery-and-remediation>. License: no reuse license is stated on the linked page.
- **Verichains Lien Finance analysis**: the public report used by the aggregate counter check. Link: <https://blog.verichains.io/p/lien-finance-hack-analysis>. License: no reuse license is stated on the linked page.
- **Pashov Audit Group Pare report**: the public report used by the reversible rate ratchet check. Link: <https://github.com/pashov/audits>. License: no reuse license is stated in the linked repository.
- **Monad Ultrafuzz announcement**: the public methodology announcement cited by the invariant harness guide. Link: <https://blog.monad.xyz/blog/ultrafuzz>. License: no reuse license is stated on the linked page.
