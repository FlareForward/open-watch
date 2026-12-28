// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IPair { function sync() external; }
contract H1 {
    mapping(address=>uint256) public balanceOf; uint256 public totalSupply;
    address public pair; uint256 public last;
    constructor(address p){ pair=p; balanceOf[p]=1000e18; totalSupply=1000e18; }
    // anyone may call once per day; debits the pair balance directly then syncs
    function dailyBurn(uint256 amt) external {
        require(block.timestamp > last + 1 days, "wait");
        last = block.timestamp;
        balanceOf[pair] -= amt; totalSupply -= amt;
        IPair(pair).sync();
    }
}
