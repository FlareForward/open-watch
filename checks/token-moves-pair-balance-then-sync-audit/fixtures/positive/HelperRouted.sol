// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IHelperPair { function sync() external; }

contract HelperRouted {
    mapping(address => uint256) public ledger;
    address public immutable lpSink;
    address public immutable rewards;

    constructor(address lpSink_, address rewards_) {
        lpSink = lpSink_;
        rewards = rewards_;
    }

    function triggerDistribution(uint256 amount) external {
        _moveOut(lpSink, rewards, amount);
        _snap(lpSink);
    }

    function _moveOut(address from, address to, uint256 amount) internal {
        ledger[from] -= amount;
        ledger[to] += amount;
    }

    function _snap(address venueAddress) internal {
        IHelperPair(venueAddress).sync();
    }
}
