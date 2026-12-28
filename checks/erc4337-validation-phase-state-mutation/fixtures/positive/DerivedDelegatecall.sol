// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes callData;
    bytes paymasterAndData;
    bytes signature;
}

contract ModulePaymaster {
    function validatePaymasterUserOp(PackedUserOperation calldata packed, bytes32, uint256) external returns (bytes memory, uint256) {
        _dispatch(packed);
        return ("", 0);
    }

    function _dispatch(PackedUserOperation calldata packed) internal {
        address chosenModule = address(bytes20(packed.paymasterAndData[0:20]));
        (bool ok,) = chosenModule.delegatecall(packed.signature);
        require(ok);
    }
}
