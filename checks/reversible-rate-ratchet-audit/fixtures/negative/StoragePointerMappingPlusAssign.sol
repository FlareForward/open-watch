// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract StoragePointerMappingPlusAssign {
    struct Totals {
        uint256 hits;
        uint256 units;
    }

    mapping(address => Totals) public totals;
    mapping(address => uint256) public high;
    mapping(address => uint256) public credit;

    function bump(address account) external {
        Totals storage current = totals[account];
        current.hits += 1;
        current.units += 1;
    }

    function ratchet(address account) external {
        uint256 rate = totals[account].hits * 1e18 / totals[account].units;
        uint256 old = high[account];
        if (rate > old) {
            high[account] = rate;
            credit[account] += rate - old;
        }
    }
}
