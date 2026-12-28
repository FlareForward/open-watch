// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract ConstantImmutableDelegateTarget {
    address public immutable immutableModule;
    address public constant CONSTANT_MODULE = 0x1111111111111111111111111111111111111111;

    constructor(address module_) {
        immutableModule = module_;
    }

    function runImmutable(bytes calldata payload) external returns (bytes memory) {
        (bool ok, bytes memory result) = immutableModule.delegatecall(payload);
        require(ok, "immutable failed");
        return result;
    }

    function runConstant(bytes calldata payload) external returns (bytes memory) {
        (bool ok, bytes memory result) = CONSTANT_MODULE.delegatecall(payload);
        require(ok, "constant failed");
        return result;
    }
}
