// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

abstract contract SelectionBase {
    function choose(uint256 left, uint256 right) internal pure returns (uint256) {
        if (left >= right) { return left; }
        return right;
    }
}

interface IInheritedProbe { function sample() external view returns (uint256); }

contract InheritedHelper is SelectionBase {
    IInheritedProbe public probe;
    uint256 public checkpoint = 1e18;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(address user, uint256 oldValue) external {
        uint256 observed = probe.sample();
        checkpoint = choose(checkpoint, observed);
        credit[user] += (checkpoint - oldValue) * units[user] / 1e18;
    }
}
