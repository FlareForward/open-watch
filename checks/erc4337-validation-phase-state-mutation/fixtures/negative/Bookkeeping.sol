// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

struct PackedUserOperation { address sender; uint256 nonce; bytes callData; bytes paymasterAndData; bytes signature; }

contract ValidationBookkeeping {
    mapping(address => uint256) public nonces;
    mapping(bytes32 => uint256) private signatureSeenAt;

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256) external returns (uint256) {
        nonces[userOp.sender] = userOp.nonce;
        signatureSeenAt[userOpHash] = block.number;
        _validateSignature(userOpHash);
        return 0;
    }

    function _validateSignature(bytes32 userOpHash) internal {
        signatureSeenAt[userOpHash] = block.timestamp;
    }
}
