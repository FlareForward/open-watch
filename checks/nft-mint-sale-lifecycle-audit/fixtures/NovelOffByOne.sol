// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Novel off-by-one: pre-loop counter checked against cap WITHOUT adding the batch
// amount. Uses non-standard identifiers (nextTokenId / numTokens / MAX_TOKENS) the
// builder's fixtures never used. TRUE POSITIVE -> should fire SUPPLY-CAP-BYPASS.
contract NovelOffByOne {
    uint256 public constant MAX_TOKENS = 777;
    uint256 public nextTokenId;

    function reserveMint(uint256 numTokens) external {
        require(nextTokenId < MAX_TOKENS, "sold out");
        for (uint256 i = 0; i < numTokens; i++) {
            _safeMint(msg.sender);
            nextTokenId += 1;
        }
    }

    function _safeMint(address to) internal {}
}
