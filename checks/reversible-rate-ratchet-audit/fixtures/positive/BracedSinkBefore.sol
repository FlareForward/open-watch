// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IBracedBeforeSource {
    function read() external view returns (uint256);
}

contract BracedSinkBefore {
    IBracedBeforeSource public source;
    uint256 public mark = 1e18;
    mapping(address => uint256) public weight;
    mapping(address => uint256) public credit;

    function settle(address user) external {
        uint256 cur = source.read();
        if (cur > mark) {
            uint256 change = cur - mark;
            credit[user] += change * weight[user] / 1e18;
            mark = cur;
        }
    }
}
