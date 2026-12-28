// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRatchetEarlyPrice { function pricePerShare() external view returns (uint256); }

contract RatchetExternalSinkBeforeGuard {
    IRatchetEarlyPrice public ext;
    uint256 public peak;
    uint256 public credited;

    function settle(uint256 q) external {
        uint256 o = peak;
        uint256 r = ext.pricePerShare();
        credited += q * (r - o) / 1e18;
        if (r > o) peak = r;
    }
}
