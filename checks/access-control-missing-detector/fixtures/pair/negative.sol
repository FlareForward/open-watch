// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract FeeRouter {
    address public immutable owner;
    address public treasury;
    uint256 public feeBps;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor(address initialTreasury) {
        owner = msg.sender;
        treasury = initialTreasury;
    }

    function setFeeBps(uint256 newFeeBps) external onlyOwner {
        require(newFeeBps <= 1_000, "too high");
        feeBps = newFeeBps;
    }

    function setTreasury(address newTreasury) external onlyOwner {
        require(newTreasury != address(0), "zero");
        treasury = newTreasury;
    }
}
