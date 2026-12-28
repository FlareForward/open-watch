// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract FirstCallerInitializer {
    bool private initialized;
    address public owner;

    modifier initializer() {
        require(!initialized, "already initialized");
        initialized = true;
        _;
    }

    function initialize(address initialOwner) external initializer {
        owner = initialOwner;
    }
}
