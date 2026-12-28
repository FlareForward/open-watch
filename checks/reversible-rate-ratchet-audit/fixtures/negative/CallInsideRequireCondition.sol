// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IConditionRate { function rate() external view returns (uint256); }

contract CallInsideRequireCondition {
    IConditionRate public source;
    uint256 public mark;

    function update() external {
        uint256 prior = mark;
        uint256 observed = source.rate();
        mark = observed > mark ? observed : mark;
        require(_acceptable(mark - prior), "jump");
    }

    function _acceptable(uint256 amount) internal pure returns (bool) { return amount < 1e18; }
}
