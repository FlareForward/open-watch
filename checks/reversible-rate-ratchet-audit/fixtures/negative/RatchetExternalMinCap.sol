// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRatchetMinRate { function pricePerShare() external view returns (uint256); }

contract RatchetExternalMinCap {
    IRatchetMinRate public ext;
    uint256 public cap = 2e18;
    uint256 public stored;
    uint256 public credit;

    function settle(uint256 oldValue) external {
        stored = UnknownMath.min(ext.pricePerShare(), cap);
        credit += stored - oldValue;
    }
}
