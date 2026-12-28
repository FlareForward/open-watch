// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MonotoneMappingLocal {
    mapping(address => uint256) public cumulative;
    mapping(address => uint256) public checkpoint;
    mapping(address => uint256) public credit;

    function add(address user, uint256 amount) external { cumulative[user] += amount; }

    function settle(address user) external {
        uint256 oldValue = checkpoint[user];
        uint256 working = checkpoint[user];
        uint256 supplied = cumulative[user];
        if (supplied > working) working = supplied;
        checkpoint[user] = working;
        credit[user] += (checkpoint[user] - oldValue) * 2;
    }
}
