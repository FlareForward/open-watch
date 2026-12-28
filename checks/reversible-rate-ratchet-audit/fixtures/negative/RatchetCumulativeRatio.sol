// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract RatchetCumulativeRatio {
    uint256 public a;
    uint256 public b;
    uint256 public peak;
    uint256 public credit;

    function append(uint256 x, uint256 y) external { a += x; b += y; }
    function rate() public view returns (uint256) { return a * 1e18 / b; }
    function settle(uint256 q) external {
        uint256 oldValue = peak;
        uint256 r = rate();
        peak = r > oldValue ? r : oldValue;
        credit += q * (peak - oldValue) / 1e18;
    }
}
