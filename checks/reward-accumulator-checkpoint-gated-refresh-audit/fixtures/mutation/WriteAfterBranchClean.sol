// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic mutation control; not victim source.
contract WriteAfterBranchClean {
    uint256 public rewardBalance;
    uint256 public checkpoint;
    uint256 public accumulator;

    function update(bool gate) external {
        uint256 live = rewardBalance;
        accumulator += live - checkpoint;
        if (gate) {
            accumulator += 0;
        }
        checkpoint = live;
    }
}
