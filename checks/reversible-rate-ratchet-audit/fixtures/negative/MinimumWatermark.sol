// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IFloorView {
    function inspect() external view returns (uint256);
}

contract MinimumWatermark {
    IFloorView public source;
    uint256 public floor = type(uint256).max;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(address user, uint256 prior) external {
        uint256 fresh = source.inspect();
        floor = fresh < floor ? fresh : floor;
        credit[user] += (prior - floor) * units[user];
    }
}
