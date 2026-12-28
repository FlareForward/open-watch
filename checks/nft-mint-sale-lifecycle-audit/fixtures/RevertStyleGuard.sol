// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// The exact ff2 failure class: privileged functions guarded by MODERN guard styles
// with NO modifier at all -- `if (msg.sender != owner) revert NotOwner();` (with and
// without a brace block) and an inline require(msg.sender == owner). All three are
// genuinely guarded. BENIGN -> PRIVILEGED-FN-MISSING-ACCESS-CONTROL must NOT fire.
contract RevertStyleGuard {
    error NotOwner();

    address public owner;
    string public baseURI;
    uint256 public feeBps;

    constructor() {
        owner = msg.sender;
    }

    // Statement-form if-revert guard.
    function setBaseURI(string memory _uri) external {
        if (msg.sender != owner) revert NotOwner();
        baseURI = _uri;
    }

    // Block-form if-revert guard.
    function withdraw() external {
        if (msg.sender != owner) {
            revert NotOwner();
        }
        payable(owner).transfer(address(this).balance);
    }

    // Classic in-body require guard, non-canonical operand order.
    function setFeeBps(uint256 _bps) external {
        require(owner == msg.sender, "not owner");
        feeBps = _bps;
    }
}
