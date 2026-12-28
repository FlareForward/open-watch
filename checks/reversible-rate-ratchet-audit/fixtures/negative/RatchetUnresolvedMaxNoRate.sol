// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract RatchetUnresolvedMaxNoRate {
    uint256 public best;
    uint256 public credit;

    function settle(uint256 supplied) external {
        uint256 oldValue = best;
        uint256 nextValue = UnknownMath.max(supplied, oldValue);
        best = nextValue;
        credit += nextValue - oldValue;
    }
}
