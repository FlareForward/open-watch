// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract AllGuardedOwner {
    address private owner;
    uint256 public value;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function setValue(uint256 newValue) external onlyOwner {
        value = newValue;
    }

    function setOwner(address newOwner) external onlyOwner {
        owner = newOwner;
    }
}
