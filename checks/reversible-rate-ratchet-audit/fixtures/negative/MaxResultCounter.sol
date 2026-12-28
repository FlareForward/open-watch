// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MaxResultCounter {
    uint256 public cumulative;
    uint256 public stored;
    uint256 public reward;

    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }

    function add(uint256 amount) external { cumulative += amount; }

    function settle() external {
        uint256 chosen = max(cumulative, stored);
        reward += chosen - stored;
        stored = chosen;
    }
}
