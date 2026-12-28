// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract FeeRouter {
    address public treasury;
    uint256 public feeBps;

    constructor(address initialTreasury) {
        treasury = initialTreasury;
    }

    function setFeeBps(uint256 newFeeBps) external {
        require(newFeeBps <= 1_000, "too high");
        feeBps = newFeeBps;
    }

    function setTreasury(address newTreasury) external {
        require(newTreasury != address(0), "zero");
        treasury = newTreasury;
    }
}
