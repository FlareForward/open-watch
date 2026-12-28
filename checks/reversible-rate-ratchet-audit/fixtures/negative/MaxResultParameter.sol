// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MaxResultParameter {
    uint256 public stored;
    uint256 public reward;

    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }

    function settle(uint256 supplied) external {
        uint256 chosen = max(supplied, stored);
        reward += chosen - stored;
        stored = chosen;
    }
}
