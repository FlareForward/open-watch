// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IOverwriteView {
    function inspect() external view returns (uint256);
}

contract PlainOverwrite {
    IOverwriteView public source;
    uint256 public stored;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(address user, uint256 prior) external {
        stored = source.inspect();
        credit[user] += (stored - prior) * units[user];
    }
}
