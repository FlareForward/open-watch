// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// CONTROL for SealedFlipBack: identical shape but flag named `locked`, which IS
// in both LIFECYCLE_FLAG_RE and ONE_WAY_FLAG_RE. Flip-back must fire here.
contract LockedFlipBack {
    bool public locked;
    address public owner;
    uint256 public nextId;

    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }

    function _safeMint(address to, uint256 id) internal {}

    function mint() external payable {
        require(!locked, "locked");
        _safeMint(msg.sender, nextId++);
    }

    function lock() external onlyOwner { locked = true; }

    function reopen() external onlyOwner { locked = false; }
}
