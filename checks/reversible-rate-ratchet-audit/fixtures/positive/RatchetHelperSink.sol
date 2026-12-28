// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRatchetHelperRate { function pricePerShare() external view returns (uint256); }

contract RatchetHelperSink {
    IRatchetHelperRate public ext;
    uint256 public peak;
    uint256 public paid;

    function settle(uint256 sh) external {
        uint256 oldValue = peak;
        uint256 r = ext.pricePerShare();
        if (r > oldValue) peak = r;
        _book(sh, peak - oldValue);
    }

    function _book(uint256 sh, uint256 delta) internal {
        paid += sh * delta / 1e18;
    }
}
