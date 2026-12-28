// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

interface ISyntheticSupplyToken { function balanceOf(address) external view returns (uint256); }

/// @notice Synthetic reconstruction for detector testing; not victim source.
contract TokenSupplyGuard {
    ISyntheticSupplyToken public rewardToken;
    uint256 public totalSupply;
    uint256 public lastBalance;
    uint256 public rewardPerShare;

    function update(bool refresh) external {
        uint256 live = rewardToken.balanceOf(address(this));
        if (totalSupply != 0) {
            rewardPerShare += (live - lastBalance) / totalSupply;
        }
        if (refresh) lastBalance = live;
    }
}
