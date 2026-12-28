// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic reconstruction for detector testing; not victim source.
contract InternalHelperAccrual {
    uint256 public accounted;
    uint256 public rewardBalance;
    uint256 public accumulator;

    function update(bool enabled, bool refresh) external {
        if (enabled) _accrue();
        if (refresh) accounted = rewardBalance;
    }

    function _accrue() internal {
        uint256 live = rewardBalance;
        accumulator = accumulator + (live - accounted);
    }
}
