// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract AdminRegistryDelegateTarget {
    address private admin;
    mapping(bytes32 => address) private registeredTarget;

    constructor() {
        admin = msg.sender;
    }

    function setRegisteredTarget(bytes32 key, address target) external {
        require(msg.sender == admin, "not admin");
        registeredTarget[key] = target;
    }

    function invoke(bytes32 key, bytes calldata payload) external returns (bytes memory) {
        address target = registeredTarget[key];
        (bool ok, bytes memory result) = target.delegatecall(payload);
        require(ok, "delegate failed");
        return result;
    }
}
