// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract StoragePointerScalarUnaryIncrement {
    struct Totals {
        uint256 hits;
        uint256 units;
    }

    Totals public totals;
    uint256 public high;
    uint256 public credit;

    function bump() external {
        Totals storage current = totals;
        current.hits++;
        ++current.units;
    }

    function ratchet() external {
        uint256 rate = totals.hits * 1e18 / totals.units;
        uint256 old = high;
        if (rate > old) {
            high = rate;
            credit += rate - old;
        }
    }
}
