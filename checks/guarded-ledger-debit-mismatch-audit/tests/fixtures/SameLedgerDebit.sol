// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SameLedgerDebit {
    mapping(address => uint256) public spendable;
    mapping(address => uint256) public totalBalance;

    function spend(uint256 amount) external {
        require(spendable[msg.sender] >= amount, "insufficient spendable");
        unchecked {
            spendable[msg.sender] -= amount;
        }
    }
}
