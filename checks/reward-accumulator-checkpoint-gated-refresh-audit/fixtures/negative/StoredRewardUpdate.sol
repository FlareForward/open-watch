// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic stored-reward control; not upstream or victim source.
contract StoredRewardUpdate {
    uint256 public rewardBalance;
    uint256 public lastUpdateBalance;
    uint256 public rewardPerTokenStored;

    function updateReward() external {
        uint256 applicable = rewardBalance;
        rewardPerTokenStored = rewardPerTokenStored + (applicable - lastUpdateBalance);
        lastUpdateBalance = applicable;
    }
}
