// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract MissingRoleGate {
    bytes32 private constant EXECUTOR_ROLE = keccak256("EXECUTOR_ROLE");

    function dispatch(address plugin, bytes calldata command) external returns (bytes memory) {
        // onlyRole(EXECUTOR_ROLE) was intended but is not actually present.
        // require(hasRole(EXECUTOR_ROLE, msg.sender), "missing role");
        (bool ok, bytes memory result) = plugin.delegatecall(command);
        require(ok, "delegatecall failed");
        return result;
    }
}
