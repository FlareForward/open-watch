// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract DeleteResetsCounter {
    uint256 public hits;
    uint256 public units;
    uint256 public high;
    uint256 public credit;

    function bump() external {
        hits++;
        units++;
    }

    function resetHits() external {
        delete hits;
    }

    function ratchet() external {
        uint256 rate = hits * 1e18 / units;
        uint256 old = high;
        if (rate > old) {
            high = rate;
            credit += rate - old;
        }
    }
}
