// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRatchetNoWriteRate { function pricePerShare() external view returns (uint256); }

contract RatchetUnresolvedMaxNoWriteback {
    IRatchetNoWriteRate public ext;
    uint256 public best;
    uint256 public credit;

    function settle() external {
        uint256 oldValue = best;
        uint256 nextValue = UnknownMath.max(ext.pricePerShare(), oldValue);
        credit += nextValue - oldValue;
    }
}
