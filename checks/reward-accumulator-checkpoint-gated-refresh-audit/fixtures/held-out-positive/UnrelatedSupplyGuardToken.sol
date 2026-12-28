// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

// Synthetic reconstruction for detector testing; this is not victim source.
interface IHeldOutRewardToken {
    function balanceOf(address account) external view returns (uint256);
}

contract UnrelatedSupplyGuardToken {
    IHeldOutRewardToken public immutable rewardToken;
    uint256 public totalShares;
    uint256 public lastBalance;
    uint256 public rewardPerShare;

    constructor(IHeldOutRewardToken token_) {
        rewardToken = token_;
    }

    function setTotalShares(uint256 shares) external {
        totalShares = shares;
    }

    function accrue(bool refreshCheckpoint) external {
        if (totalShares != 0) {
            uint256 liveBalance = rewardToken.balanceOf(address(this));
            uint256 newlyReceived = _unsignedDelta(liveBalance, lastBalance);
            rewardPerShare = rewardPerShare + (newlyReceived / totalShares);
        }

        if (refreshCheckpoint) {
            lastBalance = rewardToken.balanceOf(address(this));
        }
    }

    function _unsignedDelta(uint256 current, uint256 previous)
        internal
        pure
        returns (uint256)
    {
        return current - previous;
    }
}
