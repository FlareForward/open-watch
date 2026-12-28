// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

function chooseHigh(uint256 first, uint256 second) pure returns (uint256) {
    if (first < second) return second;
    return first;
}

interface IFreeQuote { function quote() external view returns (uint256); }

contract FreeFunctionIfLarger {
    IFreeQuote public source;
    uint256 public high;
    uint256 public paid;

    function update() external {
        uint256 oldHigh = high;
        high = chooseHigh(high, source.quote());
        paid += high - oldHigh;
    }
}
