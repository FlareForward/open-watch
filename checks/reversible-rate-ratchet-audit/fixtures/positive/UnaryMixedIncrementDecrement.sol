// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract UnaryMixedIncrementDecrement {
    uint256 public numerator;
    uint256 public denominator;
    uint256 public high;
    uint256 public credit;

    function increase() external {
        numerator++;
        ++denominator;
    }

    function reverseNumerator() external {
        numerator--;
    }

    function ratchet() external {
        uint256 rate = numerator * 1e18 / denominator;
        uint256 old = high;
        if (rate > old) {
            high = rate;
            credit += rate - old;
        }
    }
}
