// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

struct PackedUserOperation { address sender; uint256 nonce; bytes callData; bytes paymasterAndData; bytes signature; }

contract SignatureReadsOnly {
    address verifier;

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256) external view returns (uint256) {
        (bool ok, bytes memory output) = verifier.staticcall(
            abi.encodeWithSignature("isValid(bytes32,bytes)", userOpHash, userOp.signature)
        );
        require(ok && output.length >= 32);
        return 0;
    }
}
