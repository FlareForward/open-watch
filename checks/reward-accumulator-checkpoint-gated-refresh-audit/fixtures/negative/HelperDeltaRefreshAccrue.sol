// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic reconstruction for detector validation; not victim source.
contract HelperDeltaRefreshAccrue {
    uint256 public liveBalance;
    uint256 public lastBalance;
    uint256 public accumulator;

    function update() external {
        uint256 delta = _delta(liveBalance, lastBalance);
        lastBalance = liveBalance;
        accumulator += delta;
    }

    function _delta(uint256 current, uint256 previous)
        internal
        pure
        returns (uint256)
    {
        return current - previous;
    }
}
