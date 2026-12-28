// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract EmptyOnlyAuthorized {
    address public owner;

    modifier onlyAuthorized() {
        _;
    }

    function setOwner(address newOwner) external onlyAuthorized {
        owner = newOwner;
    }
}
