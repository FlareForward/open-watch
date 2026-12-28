// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// FP control: a payable mint that DOES tie msg.value to price * quantity and DOES
// bound the full quantity against MAX_SUPPLY -> rules 1 and 2 must stay silent.
contract PaidMintGuarded {
    uint256 public constant MAX_SUPPLY = 500;
    uint256 public constant PRICE = 1 ether;
    uint256 public totalSupply;
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function mint(uint256 quantity) external payable {
        require(totalSupply + quantity <= MAX_SUPPLY, "exceeds max supply");
        require(msg.value == PRICE * quantity, "wrong payment");
        for (uint256 i = 0; i < quantity; i++) {
            _safeMint(msg.sender);
            totalSupply += 1;
        }
    }

    function _safeMint(address to) internal {}
}
