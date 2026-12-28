// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic control for detector testing; not victim source.
contract TimeFunctionIncrement {
    uint256 public checkpoint;
    uint256 public accumulator;

    function update(bool refresh) external {
        accumulator = accumulator + block.timestamp / 1 days;
        if (refresh) checkpoint = block.timestamp;
    }
}
