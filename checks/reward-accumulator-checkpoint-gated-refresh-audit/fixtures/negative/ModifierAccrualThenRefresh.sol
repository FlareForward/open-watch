// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic control for detector testing; not victim source.
contract ModifierAccrualThenRefresh {
    uint256 public rewardBalance;
    uint256 public checkpoint;
    uint256 public accumulator;

    modifier accrueFirst() {
        accumulator += rewardBalance - checkpoint;
        _;
    }

    function update() external accrueFirst { checkpoint = rewardBalance; }
}
