// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ISumRate { function rate() external view returns (uint256); }

contract SumWithoutSubtraction {
    ISumRate public source;
    uint256 public mark;
    uint256 public average;

    function update() external {
        uint256 prior = mark;
        uint256 observed = source.rate();
        mark = observed > mark ? observed : mark;
        average = (mark + prior) / 2;
    }
}
