// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract RatchetConstantRatio {
    uint256 public constant A = 2e18;
    uint256 public constant B = 1e18;
    uint256 public peak;
    uint256 public credit;

    function rate() public pure returns (uint256) { return A * 1e18 / B; }
    function settle(uint256 q) external {
        uint256 oldValue = peak;
        uint256 r = rate();
        peak = r > oldValue ? r : oldValue;
        credit += q * (peak - oldValue) / 1e18;
    }
}
