// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic reconstruction for detector validation; not victim source.
contract CheckpointBeforeSubtraction {
    uint256 public liveBalance;
    uint256 public lastBalance;
    uint256 public accumulator;

    function update(uint256 staleSnapshot) external {
        lastBalance = staleSnapshot;
        uint256 delta = liveBalance - lastBalance;
        accumulator += delta;
    }
}
