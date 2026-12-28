// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ISubRate { function rate() external view returns (uint256); }

contract SubtractionDeltaState {
    ISubRate public source;
    uint256 public mark;
    uint256 public credit;

    function update() external {
        uint256 prior = mark;
        uint256 observed = source.rate();
        mark = observed > mark ? observed : mark;
        credit = mark - prior;
    }
}
