// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract VestingDelegator {
    mapping(address => uint256) public totalBalance;
    mapping(address => uint256) public spendable;

    function delegateLocked(uint256 amount) external {
        require(totalBalance[msg.sender] >= amount, "insufficient total");
        unchecked {
            spendable[msg.sender] -= amount;
        }
    }
}
