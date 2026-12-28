// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// NOVEL PROBE (adversarial lens): msg.sender cached into a helper variable, then
// compared. Genuinely guarded. Charter expectation: rule 3 must NOT fire.
contract GuardHelperVariable {
    error NotOwner();
    address public owner;
    uint256 public price;

    constructor() { owner = msg.sender; }

    function setPrice(uint256 _p) external {
        address caller = msg.sender;
        if (caller != owner) revert NotOwner();
        price = _p;
    }
}
