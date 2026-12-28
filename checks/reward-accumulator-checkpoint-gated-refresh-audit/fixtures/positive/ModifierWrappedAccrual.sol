// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic reconstruction for detector testing; not victim source.
contract ModifierWrappedAccrual {
    uint256 public rewardBalance;
    uint256 public checkpoint;
    uint256 public accumulator;

    modifier accrueFirst() {
        uint256 live = rewardBalance;
        accumulator += live - checkpoint;
        _;
    }

    function touch(bool refresh) external accrueFirst {
        if (refresh) checkpoint = rewardBalance;
    }
}
