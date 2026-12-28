// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// CARVE-OUT PIN (maintainer decision, locked): `locked` is set true AND cleared
// back to false within the SAME function body -- an inline reentrancy mutex
// (`require(!locked); locked = true; ...; locked = false;`), NOT a lifecycle
// flag. Rule 4 must NOT fire (neither subcase). Pre-carve-out this pattern
// false-fired the flip-back subcase. Fixture must scan fully clean.
contract InlineMutexMint {
    bool private locked;
    address public owner;
    uint256 public nextId;

    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }

    function _safeMint(address to, uint256 id) internal {}

    function mint() external {
        require(!locked, "reentrant");
        locked = true;
        _safeMint(msg.sender, nextId++);
        locked = false;
    }

    function withdraw() external onlyOwner {
        payable(msg.sender).transfer(address(this).balance);
    }
}
