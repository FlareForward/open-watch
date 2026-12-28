// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic reconstruction for detector validation; not victim source.
contract ConditionalRefreshAfterSubtraction {
    uint256 public liveBalance;
    uint256 public lastBalance;
    uint256 public accumulator;

    function update(bool refresh) external {
        uint256 delta = liveBalance - lastBalance;
        if (refresh) {
            lastBalance = liveBalance;
        }
        accumulator = accumulator + delta;
    }
}
