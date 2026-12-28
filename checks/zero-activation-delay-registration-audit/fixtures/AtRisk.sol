// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract AtRiskSgxProverRegistry {
    uint256 public constant INSTANCE_VALIDITY_DELAY = 0;

    struct Instance {
        bool trusted;
        uint256 registeredAt;
    }

    mapping(address => Instance) public sgxInstances;
    mapping(bytes32 => bool) public processedCheckpoints;

    function registerInstanceAndSaveCheckpoint(
        address instance,
        bytes32 checkpoint,
        bytes calldata quote
    ) external {
        require(quote.length > 0, "quote required");
        sgxInstances[instance] = Instance({trusted: true, registeredAt: block.timestamp});
        require(sgxInstances[instance].trusted, "instance not trusted");
        processedCheckpoints[checkpoint] = true;
    }
}
