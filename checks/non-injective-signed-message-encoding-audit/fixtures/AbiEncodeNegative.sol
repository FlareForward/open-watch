// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library ECDSA {
    function recover(bytes32 hash, bytes memory signature) internal pure returns (address) {
        hash;
        signature;
        return address(0xBEEF);
    }
}

contract AbiEncodeNegative {
    address public validator;

    function redeem(bytes calldata recipientBytes, bytes calldata amountBytes, bytes calldata signature) external view {
        bytes32 digest = keccak256(abi.encode(recipientBytes, amountBytes));
        address signer = ECDSA.recover(digest, signature);
        require(signer == validator, "bad signature");
    }
}
