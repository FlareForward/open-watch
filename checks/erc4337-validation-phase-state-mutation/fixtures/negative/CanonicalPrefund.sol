// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

struct PackedUserOperation { address sender; uint256 nonce; bytes callData; bytes paymasterAndData; bytes signature; }

contract CanonicalPrefund {
    address immutable entryPoint;

    constructor(address ep) {
        entryPoint = ep;
    }

    function validateUserOp(PackedUserOperation calldata userOp, bytes32, uint256 missingAccountFunds) external returns (uint256) {
        _validateSignature(userOp);
        _payPrefund(missingAccountFunds);
        return 0;
    }

    function _validateSignature(PackedUserOperation calldata) internal {}

    function _payPrefund(uint256 missingAccountFunds) internal {
        if (missingAccountFunds != 0) {
            (bool success,) = payable(entryPoint).call{value: missingAccountFunds}("");
            require(success);
        }
    }
}
