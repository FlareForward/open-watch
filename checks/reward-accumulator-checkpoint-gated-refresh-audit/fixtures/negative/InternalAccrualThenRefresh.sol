// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic control for detector testing; not victim source.
contract InternalAccrualThenRefresh {
    uint256 public rewardBalance;
    uint256 public checkpoint;
    uint256 public accumulator;

    function update(bool accrue) external {
        if (accrue) _accrue();
        checkpoint = rewardBalance;
    }

    function _accrue() internal { accumulator += rewardBalance - checkpoint; }
}
