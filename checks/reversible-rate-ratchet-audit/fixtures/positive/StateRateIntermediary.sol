// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
interface IRr { function rate() external view returns (uint256); }
contract P18 {
    IRr public o; uint256 public lastRate; uint256 public mark; uint256 public owed; uint256 public bal;
    function poke() external {
        lastRate = o.rate();
        uint256 old = mark;
        if (lastRate > mark) mark = lastRate;
        owed += bal * (mark - old) / 1e18;
    }
}
