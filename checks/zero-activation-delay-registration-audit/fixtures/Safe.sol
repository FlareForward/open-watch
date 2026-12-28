// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SafeSgxProverRegistry {
    uint256 public constant ACTIVATION_DELAY = 1 hours;

    struct Instance {
        bool trusted;
        uint256 registeredAt;
    }

    mapping(address => Instance) public sgxInstances;
    mapping(bytes32 => bool) public processedCheckpoints;

    function registerInstance(address instance, bytes calldata quote) external {
        require(quote.length > 0, "quote required");
        sgxInstances[instance] = Instance({trusted: true, registeredAt: block.timestamp});
    }

    function saveCheckpoint(address instance, bytes32 checkpoint) external {
        Instance memory registered = sgxInstances[instance];
        require(registered.trusted, "instance not trusted");
        require(block.timestamp >= registered.registeredAt + ACTIVATION_DELAY, "activation delay");
        processedCheckpoints[checkpoint] = true;
    }
}
