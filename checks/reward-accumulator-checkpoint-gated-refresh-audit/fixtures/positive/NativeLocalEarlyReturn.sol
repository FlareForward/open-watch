// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic reconstruction for detector testing; not victim source.
contract NativeLocalEarlyReturn {
    uint256 public lastNative;
    uint256 public accumulatedFees;

    function collect(bool payNow) external payable {
        uint256 live = address(this).balance;
        uint256 delta = live - lastNative;
        accumulatedFees = accumulatedFees + delta;
        if (payNow) return;
        lastNative = live;
    }
}
