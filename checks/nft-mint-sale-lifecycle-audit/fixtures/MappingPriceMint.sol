// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Price read from a per-tier mapping, NOT a constant. The mint DOES tie msg.value
// to the mapping price * quantity, so it is correctly guarded. BENIGN payment ->
// MINT-PAYMENT-BYPASS must NOT fire.
contract MappingPriceMint {
    uint256 public constant MAX_SUPPLY = 1000;
    mapping(uint256 => uint256) public tierPrice;
    uint256 public totalSupply;

    function mint(uint256 tier, uint256 quantity) external payable {
        require(totalSupply + quantity <= MAX_SUPPLY, "cap");
        require(msg.value >= tierPrice[tier] * quantity, "underpaid");
        for (uint256 i = 0; i < quantity; i++) {
            _safeMint(msg.sender);
            totalSupply += 1;
        }
    }

    function _safeMint(address to) internal {}
}
