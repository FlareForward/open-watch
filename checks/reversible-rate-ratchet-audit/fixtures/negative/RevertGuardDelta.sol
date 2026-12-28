// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRevertRate { function rate() external view returns (uint256); }

contract RevertGuardDelta {
    IRevertRate public source;
    uint256 public mark;

    function update() external {
        uint256 prior = mark;
        uint256 observed = source.rate();
        mark = observed > mark ? observed : mark;
        if (mark - prior > 1e18) revert();
    }
}
