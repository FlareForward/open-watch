// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ICalleeProbe { function sample() external view returns (uint256); }

contract CalleeAccrual {
    ICalleeProbe public probe;
    uint256 public checkpoint = 1e18;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(address user) external {
        uint256 oldValue = checkpoint;
        uint256 observed = probe.sample();
        checkpoint = observed > checkpoint ? observed : checkpoint;
        _credit(user, (checkpoint - oldValue) * units[user] / 1e18);
    }

    function _credit(address user, uint256 amount) internal {
        credit[user] += amount;
    }
}
