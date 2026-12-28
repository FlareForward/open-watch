// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract MappingCumulativeIncrementOnly {
    mapping(address => uint256) public cum;
    mapping(address => uint256) public units;
    mapping(address => uint256) public topIdx;
    mapping(address => uint256) public credit;
    function notify(address t, uint256 r) external { cum[t] += r; }
    function stake(address t, uint256 s) external { units[t] += s; }
    function sync(address t, uint256 mine) external {
        uint256 last = topIdx[t];
        uint256 idx = cum[t] * 1e18 / units[t];
        if (idx > topIdx[t]) topIdx[t] = idx;
        credit[msg.sender] += (topIdx[t] - last) * mine / 1e18;
    }
}
