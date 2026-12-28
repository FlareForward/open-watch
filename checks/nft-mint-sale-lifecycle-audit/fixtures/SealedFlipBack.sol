// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// NOVEL rule-4 flip-back variant on a flag name the fixtures never used: `sealed`.
// seal() sets it true; ownerReopen() sets it back false. Must fire flip-back.
// Mint checks the flag, so mint-not-gated must NOT fire.
contract SealedFlipBack {
    bool public sealed;
    address public owner;
    uint256 public nextId;

    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }

    function _safeMint(address to, uint256 id) internal {}

    function mint() external payable {
        require(!sealed, "sealed");
        _safeMint(msg.sender, nextId++);
    }

    function seal() external onlyOwner { sealed = true; }

    function reopen() external onlyOwner { sealed = false; }
}
