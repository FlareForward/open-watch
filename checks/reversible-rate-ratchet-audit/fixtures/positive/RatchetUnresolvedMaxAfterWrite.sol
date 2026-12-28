// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRatchetMaxPreview { function previewRedeem(uint256) external view returns (uint256); }

contract RatchetUnresolvedMaxAfterWrite {
    IRatchetMaxPreview public ext;
    uint256 public best;
    uint256 public accrued;

    function settle() external {
        uint256 oldValue = best;
        uint256 nextValue = UnknownMath.max(oldValue, ext.previewRedeem(1e18));
        best = nextValue;
        accrued += nextValue - oldValue;
    }
}
