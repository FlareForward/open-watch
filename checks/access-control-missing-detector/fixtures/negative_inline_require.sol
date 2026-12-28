// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract InlineRequireGuard {
    address internal owner;
    uint256 public limit;

    constructor() {
        owner = msg.sender;
    }

    function setLimit(uint256 newLimit) external {
        require(msg.sender == owner, "not owner");
        limit = newLimit;
    }
}
