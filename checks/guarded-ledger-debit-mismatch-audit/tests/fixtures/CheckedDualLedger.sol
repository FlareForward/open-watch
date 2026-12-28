// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CheckedDualLedger {
    mapping(address => uint256) public totalBalance;
    mapping(address => uint256) public spendable;

    function debitBoth(uint256 amount) external {
        totalBalance[msg.sender] -= amount;
        spendable[msg.sender] -= amount;
    }
}
