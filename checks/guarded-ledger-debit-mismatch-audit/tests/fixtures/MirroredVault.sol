// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

contract MirroredVault {
    mapping(address => uint256) public principal;
    mapping(address => uint256) public mirrored;

    function withdraw(address user, uint256 amt) external {
        require(principal[user] >= amt, "insufficient principal");
        mirrored[user] = mirrored[user] - amt;
    }
}
