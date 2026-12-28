// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IPair { function sync() external; }
contract H3 {
    mapping(address=>uint256) public balanceOf; address public owner; address public ammPair; address public keeper;
    constructor(address p){ owner=msg.sender; ammPair=p; balanceOf[p]=900e18; }
    function setKeeper(address k) external { keeper = k; } // no access control
    function rebalance(uint256 n) external { require(msg.sender==keeper,"k"); balanceOf[ammPair]-=n; balanceOf[address(0xdead)]+=n; IPair(ammPair).sync(); }
}
