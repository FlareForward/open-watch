// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract BadDispatch {
    function forward(address target, bytes calldata payload) external returns (bytes memory) {
        (bool ok, bytes memory result) = target.delegatecall(payload);
        require(ok, "delegatecall failed");
        return result;
    }
}
