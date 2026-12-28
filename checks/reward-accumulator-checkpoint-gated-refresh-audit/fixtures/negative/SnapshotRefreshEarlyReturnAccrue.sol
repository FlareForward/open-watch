// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic reconstruction for detector validation; not victim source.
contract SnapshotRefreshEarlyReturnAccrue {
    uint256 public liveBalance;
    uint256 public lastBalance;
    uint256 public rewardPerShare;

    function update() external {
        uint256 balanceSnapshot = liveBalance;
        uint256 delta = balanceSnapshot - lastBalance;
        lastBalance = balanceSnapshot;
        if (delta == 0) return;
        rewardPerShare = rewardPerShare + delta;
    }
}
