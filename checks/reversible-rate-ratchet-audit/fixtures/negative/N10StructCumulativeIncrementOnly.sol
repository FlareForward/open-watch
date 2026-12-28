// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract N10 {
    struct Pool { uint256 acc; uint256 shares; uint256 top; }
    Pool public pool;
    mapping(address => uint256) public userUnits;
    mapping(address => uint256) public credit;
    function feed(uint256 r) external { pool.acc += r; }
    function join(uint256 s) external { unchecked { pool.shares += s; } userUnits[msg.sender] += s; }
    function sync(address u) external {
        uint256 last = pool.top;
        uint256 ratio = pool.acc * 1e18 / pool.shares;
        if (ratio > pool.top) pool.top = ratio;
        credit[u] += (pool.top - last) * userUnits[u] / 1e18;
    }
}
