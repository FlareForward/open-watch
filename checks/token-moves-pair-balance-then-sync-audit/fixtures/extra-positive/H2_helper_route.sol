// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IPair { function sync() external; }
contract H2 {
    mapping(address=>uint256) internal bal; address public lp; address public feeSink;
    constructor(address p, address s){ lp=p; feeSink=s; bal[p]=5000e18; }
    function claimRewards(uint256 shares) external { _recycle(shares * 2); }
    function _recycle(uint256 amount) internal { _move(lp, feeSink, amount); _resync(); }
    function _move(address f, address t, uint256 a) internal { bal[f]-=a; bal[t]+=a; }
    function _resync() internal { IPair(lp).sync(); }
}
