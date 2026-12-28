// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract OwnerConventionMissingAccess {
    address public owner;
    uint256 public thing;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function rotateOwner(address newOwner) external onlyOwner {
        owner = newOwner;
    }

    function setThing(uint256 newThing) external {
        thing = newThing;
    }
}
