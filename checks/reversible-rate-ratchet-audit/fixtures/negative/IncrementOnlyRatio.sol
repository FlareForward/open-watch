// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract IncrementOnlyRatio {
    uint256 public assets;
    uint256 public supply;
    uint256 public mark;
    uint256 public credit;

    function deposit(uint256 amount) external { assets += amount; supply += amount; }

    function accrue() external {
        uint256 prior = mark;
        uint256 observed = assets * 1e18 / supply;
        mark = observed > mark ? observed : mark;
        credit += mark - prior;
    }
}
