// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic control for detector testing; not victim source.
contract ReverseSubtraction {
    uint256 public rewardBalance;
    uint256 public checkpoint;
    uint256 public accumulator;

    function update(bool refresh) external {
        accumulator += checkpoint - rewardBalance;
        if (refresh) checkpoint = rewardBalance;
    }
}
