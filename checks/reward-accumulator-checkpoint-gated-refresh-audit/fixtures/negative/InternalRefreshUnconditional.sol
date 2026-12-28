// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic control for detector testing; not victim source.
contract InternalRefreshUnconditional {
    uint256 public rewardBalance;
    uint256 public checkpoint;
    uint256 public accumulator;

    function update() external {
        uint256 live = rewardBalance;
        accumulator += live - checkpoint;
        _refresh(live);
    }

    function _refresh(uint256 live) internal { checkpoint = live; }
}
