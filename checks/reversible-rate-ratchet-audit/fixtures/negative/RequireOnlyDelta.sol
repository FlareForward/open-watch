// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRequiredRate { function rate() external view returns (uint256); }

contract RequireOnlyDelta {
    IRequiredRate public source;
    uint256 public mark;

    function update() external {
        uint256 prior = mark;
        uint256 observed = source.rate();
        mark = observed > mark ? observed : mark;
        require(mark - prior <= 1e18, "jump");
    }
}
