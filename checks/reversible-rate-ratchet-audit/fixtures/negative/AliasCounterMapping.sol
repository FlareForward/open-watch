// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract AliasCounterMapping {
    mapping(address => uint256) public cumulative;
    mapping(address => uint256) public checkpoint;
    mapping(address => uint256) public reward;

    function add(address user, uint256 amount) external { cumulative[user] += amount; }

    function settle(address user) external {
        uint256 oldCheckpoint = checkpoint[user];
        uint256 nextCounter = cumulative[user];
        checkpoint[user] = nextCounter > oldCheckpoint ? nextCounter : oldCheckpoint;
        reward[user] += checkpoint[user] - oldCheckpoint;
    }
}
