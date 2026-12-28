// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract ParameterRatchetWithPayout {
    uint256 public checkpoint;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(uint256 supplied, address user, uint256 oldValue) external {
        checkpoint = supplied > checkpoint ? supplied : checkpoint;
        credit[user] += (checkpoint - oldValue) * units[user] / 1e18;
    }
}
