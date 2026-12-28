// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract UnaryIncrementCounters {
    mapping(address => mapping(uint256 => uint256)) public hits;
    mapping(address => mapping(uint256 => uint256)) public units;
    mapping(address => uint256) public topIdx;
    mapping(address => uint256) public credit;
    function hit(address a, uint256 k) external { hits[a][k]++; units[a][k] += 1; }
    function bump(address a, uint256 k) external { ++hits[a][k]; units[a][k] = units[a][k] + 2; }
    function ratchet(address a, uint256 k) external {
        uint256 r = hits[a][k] * 1e18 / units[a][k];
        uint256 o = topIdx[a];
        if (r > o) { topIdx[a] = r; credit[a] += r - o; }
    }
}
