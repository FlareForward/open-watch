// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

interface ISyntheticAssignmentToken { function balanceOf(address) external view returns (uint256); }

/// @notice Synthetic reconstruction for detector testing; not victim source.
contract TokenAssignmentEarlyExit {
    ISyntheticAssignmentToken public token;
    uint256 public lastBalance;
    uint256 public rewards;

    function update(bool stop) external {
        uint256 balance = token.balanceOf(address(this));
        rewards = rewards + (balance - lastBalance);
        if (stop) return;
        lastBalance = balance;
    }
}
