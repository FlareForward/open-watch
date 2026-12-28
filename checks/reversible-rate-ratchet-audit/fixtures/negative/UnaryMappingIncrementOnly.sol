// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract UnaryMappingIncrementOnly {
    mapping(address => uint256) public hits;
    mapping(address => uint256) public units;
    mapping(address => uint256) public high;
    mapping(address => uint256) public credit;

    function bump(address account) external {
        hits[account]++;
        ++units[account];
    }

    function ratchet(address account) external {
        uint256 rate = hits[account] * 1e18 / units[account];
        uint256 old = high[account];
        if (rate > old) {
            high[account] = rate;
            credit[account] += rate - old;
        }
    }
}
