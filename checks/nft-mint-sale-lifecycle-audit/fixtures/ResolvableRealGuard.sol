// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Control: an in-file `onlyOwner` whose resolved body asserts msg.sender is judged
// by its body, not its name, and stays clean. The setter carries a known guard name
// whose in-file definition really asserts.
contract ResolvableRealGuard {
    address public owner;
    string public baseURI;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setBaseURI(string memory _uri) external onlyOwner {
        baseURI = _uri;
    }
}
