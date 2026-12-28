// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRatchetNoDeltaRate { function pricePerShare() external view returns (uint256); }

contract RatchetUnresolvedMaxNoDelta {
    IRatchetNoDeltaRate public ext;
    uint256 public best;
    uint256 public observations;

    function settle() external {
        uint256 oldValue = best;
        uint256 nextValue = UnknownMath.max(ext.pricePerShare(), oldValue);
        best = nextValue;
        observations += 1;
    }
}
