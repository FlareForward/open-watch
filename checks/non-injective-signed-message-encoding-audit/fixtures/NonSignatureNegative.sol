// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library Create2 {
    function computeAddress(bytes32 salt, bytes32 bytecodeHash) internal pure returns (address) {
        salt;
        bytecodeHash;
        return address(0xCAFE);
    }
}

contract NonSignatureNegative {
    event SaltObserved(bytes32 indexed salt);

    function preview(bytes calldata initCode, bytes calldata userSalt) external pure returns (address) {
        bytes32 salt = keccak256(abi.encodePacked(initCode, userSalt));
        emit SaltObserved(salt);
        return Create2.computeAddress(salt, keccak256(initCode));
    }
}
