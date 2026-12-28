// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic control for detector testing; not victim source.
contract NonSubtractingHelper {
    uint256 public rewardBalance;
    uint256 public checkpoint;
    uint256 public accumulator;

    function update(bool refresh) external {
        accumulator += _combine(rewardBalance, checkpoint);
        if (refresh) checkpoint = rewardBalance;
    }

    function _combine(uint256 left, uint256 right) internal pure returns (uint256) {
        return left + right;
    }
}
