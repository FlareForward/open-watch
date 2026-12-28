// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract NoPairReference {
    mapping(address => uint256) public balances;

    function transfer(address recipient, uint256 amount) external returns (bool) {
        balances[msg.sender] -= amount;
        balances[recipient] += amount;
        return true;
    }
}
