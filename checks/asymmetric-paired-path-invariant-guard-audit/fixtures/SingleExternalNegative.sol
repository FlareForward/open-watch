// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SingleExternalNegative {
    mapping(address => uint256) public credits;

    function creditOnly(uint256 amount) external {
        credits[msg.sender] += amount;
    }
}
