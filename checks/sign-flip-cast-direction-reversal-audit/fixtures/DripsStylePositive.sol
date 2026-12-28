// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract DripsStylePositive {
    mapping(address => int256) public ledger;
    int256 public reserve;

    function give(address receiver, uint128 uint128Amount) external {
        int128 signedAmount = int128(uint128Amount);
        reserve -= signedAmount;
        ledger[receiver] += signedAmount;
    }
}
