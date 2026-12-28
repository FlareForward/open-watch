// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IReverseObservation {
    function inspect() external view returns (uint256);
}

contract ReverseTernaryOldLocal {
    IReverseObservation public source;
    uint256 public mark = 1e18;
    mapping(address => uint256) public weight;
    mapping(address => uint256) public claim;

    function realize(address user) external {
        uint256 old = mark;
        uint256 r = source.inspect();
        mark = mark >= r ? mark : r;
        uint256 amount = weight[user] * mark / 1e18 - weight[user] * old / 1e18;
        claim[user] += amount;
    }
}
