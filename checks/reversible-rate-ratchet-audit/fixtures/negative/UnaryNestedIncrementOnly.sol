// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract UnaryNestedIncrementOnly {
    struct Totals {
        uint256 hits;
        uint256 units;
    }

    struct Account {
        mapping(uint256 => Totals) epochs;
    }

    mapping(address => Account) private accounts;
    mapping(address => mapping(uint256 => uint256)) public high;
    mapping(address => mapping(uint256 => uint256)) public credit;

    function bump(address account, uint256 epoch) external {
        accounts[account].epochs[epoch].hits++;
        ++accounts[account].epochs[epoch].units;
    }

    function ratchet(address account, uint256 epoch) external {
        uint256 rate = accounts[account].epochs[epoch].hits * 1e18
            / accounts[account].epochs[epoch].units;
        uint256 old = high[account][epoch];
        if (rate > old) {
            high[account][epoch] = rate;
            credit[account][epoch] += rate - old;
        }
    }
}
