// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract RouterShell {
    address private admin;
    mapping(address => bool) private whitelist;

    function execute(address handler, bytes calldata payload) external returns (bytes memory) {
        require(msg.sender == admin, "denied");
        require(whitelist[handler], "blocked");
        (bool passed, bytes memory reply) = handler.delegatecall(payload);
        require(passed, "delegatecall failed");
        return reply;
    }
}
