// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MaxNoRateStateWrite {
    uint256 public checkpoint;
    uint256 public units;
    uint256 public credit;

    function choose(uint256 left, uint256 right) internal pure returns (uint256) {
        if (left > right) return left;
        return right;
    }

    function settle(uint256 supplied, uint256 oldValue) external {
        checkpoint = choose(checkpoint, supplied);
        credit += (checkpoint - oldValue) * units;
    }
}
