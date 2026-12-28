// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract UnaryDecrementOnly {
    uint256 public numerator = 100;
    uint256 public denominator = 100;
    uint256 public high;
    uint256 public credit;

    function decrease() external {
        numerator--;
        --denominator;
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
