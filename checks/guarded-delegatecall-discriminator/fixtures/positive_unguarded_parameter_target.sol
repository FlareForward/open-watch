// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract UnguardedParameterDelegateTarget {
    function bounce(address implementation, bytes calldata payload) external returns (bytes memory) {
        (bool ok, bytes memory result) = implementation.delegatecall(payload);
        require(ok, "delegate failed");
        return result;
    }
}
