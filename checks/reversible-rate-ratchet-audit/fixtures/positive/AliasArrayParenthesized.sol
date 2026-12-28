// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IArrayAliasFeed { function current(uint256 id) external view returns (uint256); }

contract AliasArrayParenthesized {
    IArrayAliasFeed public feed;
    uint256[] public limits;
    mapping(uint256 => uint256) public rewards;

    function settle(uint256 id) external {
        uint256 oldLimit = limits[id];
        uint256 readout = feed.current(id);
        limits[id] = ((oldLimit > readout) ? oldLimit : readout);
        rewards[id] += limits[id] - oldLimit;
    }
}
