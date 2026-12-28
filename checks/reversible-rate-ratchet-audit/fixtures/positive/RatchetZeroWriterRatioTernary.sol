// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract RatchetZeroWriterRatioTernary {
    uint256 public a;
    uint256 public b;
    uint256 public peak;
    mapping(address => uint256) public claimable;

    function ratio() public view returns (uint256) { return a * 1e18 / b; }

    function settle(address u, uint256 bal) external {
        uint256 q = ratio();
        uint256 p = peak;
        peak = q > p ? q : p;
        claimable[u] += bal * (peak - p) / 1e18;
    }
}
