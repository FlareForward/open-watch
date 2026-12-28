// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IHelperCallProbe { function sample() external view returns (uint256); }

contract HelperRatchetCall {
    IHelperCallProbe public probe;
    uint256 public checkpoint = 1e18;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(address user) external {
        uint256 oldValue = checkpoint;
        _raise(probe.sample());
        credit[user] += (checkpoint - oldValue) * units[user] / 1e18;
    }

    function _raise(uint256 observed) internal {
        if (observed > checkpoint) checkpoint = observed;
    }
}
