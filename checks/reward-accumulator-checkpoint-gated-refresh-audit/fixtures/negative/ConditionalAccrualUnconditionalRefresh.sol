// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic control whose increment is not on every path; not victim source.
contract ConditionalAccrualUnconditionalRefresh {
    uint256 public rewardBalance;
    uint256 public checkpoint;
    uint256 public accumulator;

    function update(bool accrue) external {
        uint256 live = rewardBalance;
        if (accrue) accumulator += live - checkpoint;
        checkpoint = live;
    }
}
