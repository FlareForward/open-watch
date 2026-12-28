// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IHelperProbe { function sample() external view returns (uint256); }

contract IfReturnHelper {
    IHelperProbe public probe;
    uint256 public checkpoint = 1e18;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function larger(uint256 left, uint256 right) internal pure returns (uint256) {
        if (left > right) return left;
        return right;
    }

    function settle(address user, uint256 oldValue) external {
        uint256 observed = probe.sample();
        checkpoint = larger(observed, checkpoint);
        credit[user] += (checkpoint - oldValue) * units[user] / 1e18;
    }
}
