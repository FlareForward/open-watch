// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic reconstruction for detector testing; not victim source.
contract StateBalanceAmountGuard {
    uint256 public rewardBalance;
    uint256 public observedBalance;
    uint256 public rewardIndex;

    function claim(uint256 amount, bool synchronize) external {
        uint256 current = rewardBalance;
        if (amount > 0) rewardIndex += current - observedBalance;
        if (synchronize) observedBalance = current;
    }
}
