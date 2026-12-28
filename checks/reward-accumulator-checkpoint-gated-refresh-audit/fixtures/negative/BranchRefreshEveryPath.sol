// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic control for detector testing; not victim source.
contract BranchRefreshEveryPath {
    uint256 public rewardBalance;
    uint256 public checkpoint;
    uint256 public accumulator;

    function update(bool route) external {
        uint256 live = rewardBalance;
        accumulator += live - checkpoint;
        if (route) checkpoint = live;
        else checkpoint = rewardBalance;
    }
}
