// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IParameterProbe { function sample() external view returns (uint256); }

contract InterfaceParameter {
    uint256 public checkpoint = 1e18;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(IParameterProbe probe, address user, uint256 oldValue) external {
        uint256 observed = probe.sample();
        if (observed > checkpoint) checkpoint = observed;
        credit[user] += (checkpoint - oldValue) * units[user] / 1e18;
    }
}
