// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

function largerValue(uint256 left, uint256 right) pure returns (uint256) {
    return left > right ? left : right;
}

interface IFreeRate { function rate() external view returns (uint256); }

contract FreeFunctionLarger {
    IFreeRate public source;
    uint256 public mark;
    uint256 public accrued;

    function refresh() external {
        uint256 prior = mark;
        mark = largerValue(source.rate(), mark);
        accrued += mark - prior;
    }
}
