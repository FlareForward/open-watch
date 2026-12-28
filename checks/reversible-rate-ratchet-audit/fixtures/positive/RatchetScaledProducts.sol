// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRatchetProductRate { function pricePerShare() external view returns (uint256); }

contract RatchetScaledProducts {
    IRatchetProductRate public ext;
    uint256 public best;
    uint256 public accrued;

    function settle(uint256 q) external {
        uint256 oldValue = best;
        uint256 r = ext.pricePerShare();
        if (r > oldValue) best = r;
        accrued += q * best / 1e18 - q * oldValue / 1e18;
    }
}
