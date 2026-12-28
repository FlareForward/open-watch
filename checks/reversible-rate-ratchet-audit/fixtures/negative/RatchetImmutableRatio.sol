// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract RatchetImmutableRatio {
    uint256 public immutable a;
    uint256 public immutable b;
    uint256 public peak;
    uint256 public credit;

    constructor(uint256 first, uint256 second) { a = first; b = second; }
    function rate() public view returns (uint256) { return a * 1e18 / b; }
    function settle(uint256 q) external {
        uint256 oldValue = peak;
        uint256 r = rate();
        if (r > oldValue) peak = r;
        credit += q * (peak - oldValue) / 1e18;
    }
}
