// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract AuthorizedMappingGuard {
    error Unauthorized();

    mapping(address => bool) public authorizedContracts;
    uint256 public fee;

    modifier onlyAuthorized() {
        if (!authorizedContracts[msg.sender]) revert Unauthorized();
        _;
    }

    function setFee(uint256 newFee) external onlyAuthorized {
        fee = newFee;
    }
}
