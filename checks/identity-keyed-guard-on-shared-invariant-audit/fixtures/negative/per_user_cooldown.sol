// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract PerUserCooldown {
    mapping(address => uint256) public lastClaimAt;
    mapping(address => uint256) public credits;

    error Cooldown();

    function claim() external returns (uint256 amount) {
        if (block.timestamp <= lastClaimAt[msg.sender] + 1 days) revert Cooldown();
        amount = credits[msg.sender];
        credits[msg.sender] = 0;
        lastClaimAt[msg.sender] = block.timestamp;
    }
}
