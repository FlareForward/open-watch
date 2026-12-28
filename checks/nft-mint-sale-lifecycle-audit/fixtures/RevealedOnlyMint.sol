// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// NOVEL rule-4 FP probe: the only lifecycle-shaped bool is `revealed` -- a
// METADATA flag, not a sale gate. The mint is owner-gated and cap-free of the
// lifecycle concern. A mint not checking `revealed` is normal (reveal happens
// after mint-out). Expectation under a correct rule: no lifecycle finding.
contract RevealedOnlyMint {
    bool public revealed;
    address public owner;
    uint256 public nextId;

    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }

    function _safeMint(address to, uint256 id) internal {}

    function mint() external payable {
        _safeMint(msg.sender, nextId++);
    }

    function reveal() external onlyOwner {
        revealed = true;
    }
}
