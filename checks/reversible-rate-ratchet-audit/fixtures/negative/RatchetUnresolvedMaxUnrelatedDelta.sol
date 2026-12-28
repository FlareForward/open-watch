// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRatchetUnrelatedRate { function pricePerShare() external view returns (uint256); }

contract RatchetUnresolvedMaxUnrelatedDelta {
    IRatchetUnrelatedRate public ext;
    uint256 public best;
    uint256 public other;
    uint256 public credit;

    function settle(uint256 prior) external {
        uint256 oldValue = best;
        uint256 nextValue = UnknownMath.max(ext.pricePerShare(), oldValue);
        best = nextValue;
        credit += other - prior;
    }
}
