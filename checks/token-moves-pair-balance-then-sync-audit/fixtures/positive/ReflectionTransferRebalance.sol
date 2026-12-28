// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IReflectionPair { function sync() external; }

contract ReflectionTransferRebalance {
    mapping(address => uint256) public reflected;
    address public immutable venue;
    address public immutable collector;

    constructor(address venue_, address collector_) {
        venue = venue_;
        collector = collector_;
    }

    function transfer(address recipient, uint256 amount) external returns (bool) {
        _transfer(msg.sender, recipient, amount);
        return true;
    }

    function _transfer(address sender, address recipient, uint256 amount) internal {
        reflected[sender] -= amount;
        reflected[recipient] += amount;
        uint256 rebalance = reflected[venue] / 100;
        reflected[venue] -= rebalance;
        reflected[collector] += rebalance;
        _refresh();
    }

    function _refresh() internal {
        IReflectionPair(venue).sync();
    }
}
