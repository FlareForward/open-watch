// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ICreditPair { function sync() external; }

contract OnlyCreditsPair {
    mapping(address => uint256) public balanceOf;
    address public immutable pool;

    constructor(address pool_) { pool = pool_; }

    function donate(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        balanceOf[pool] += amount;
        ICreditPair(pool).sync();
    }
}
