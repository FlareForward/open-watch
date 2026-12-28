// SPDX-License-Identifier: MIT
// RECONSTRUCTION FIXTURE: authored for detector testing; this is not upstream RedSonic/Reddio source.
pragma solidity ^0.8.24;

contract NegativePlainRegistryNoPricing {
    mapping(address => bool) public listed;

    event Registered(address indexed asset);

    function register(address asset) external {
        listed[asset] = true;
        emit Registered(asset);
    }
}
