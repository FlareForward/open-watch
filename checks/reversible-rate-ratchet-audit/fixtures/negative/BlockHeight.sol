// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract BlockHeight {
    uint256 public checkpoint;
    mapping(address => uint256) public weight;
    mapping(address => uint256) public credit;

    function settle(address user, uint256 oldBlock) external {
        uint256 current = block.number;
        checkpoint = current > checkpoint ? current : checkpoint;
        credit[user] += (checkpoint - oldBlock) * weight[user];
    }
}
