// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
interface ILst { function getRate() external view returns (uint256); }
contract P05 {
    ILst public lst; uint256 public q; mapping(address => uint256) public paidQ; mapping(address => uint256) public credit;
    function refresh() public { uint256 now_ = lst.getRate(); if (now_ > q) q = now_; }
    function claim(address user) external {
        refresh();
        credit[user] += q - paidQ[user];
        paidQ[user] = q;
    }
}
