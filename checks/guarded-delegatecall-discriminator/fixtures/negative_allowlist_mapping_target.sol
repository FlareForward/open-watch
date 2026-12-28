// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract AllowlistedDelegateTarget {
    address private owner;
    mapping(address => bool) private allowedTarget;

    constructor(address initialTarget) {
        owner = msg.sender;
        allowedTarget[initialTarget] = true;
    }

    function execute(address plugin, bytes calldata payload) external returns (bytes memory) {
        require(msg.sender == owner, "not owner");
        require(allowedTarget[plugin], "target denied");
        (bool ok, bytes memory result) = plugin.delegatecall(payload);
        require(ok, "delegate failed");
        return result;
    }
}
