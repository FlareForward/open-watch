// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic reconstruction for detector testing; not victim source.
contract ConditionalInternalRefresh {
    uint256 public rewardBalance;
    uint256 public checkpoint;
    uint256 public accumulator;

    function distribute(bool claim) external {
        uint256 live = rewardBalance;
        accumulator += live - checkpoint;
        if (claim) _refresh(live);
    }

    function _refresh(uint256 live) internal { checkpoint = live; }
}
