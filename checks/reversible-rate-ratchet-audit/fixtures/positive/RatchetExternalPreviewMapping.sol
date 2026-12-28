// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRatchetPreview { function previewRedeem(uint256) external view returns (uint256); }

contract RatchetExternalPreviewMapping {
    IRatchetPreview public ext;
    mapping(address => uint256) public peak;
    uint256 public credited;

    function settle(address asset, uint256 q) external {
        uint256 o = peak[asset];
        uint256 r = ext.previewRedeem(1e18);
        if (r > o) peak[asset] = r;
        credited += q * (r - o) / 1e18;
    }
}
