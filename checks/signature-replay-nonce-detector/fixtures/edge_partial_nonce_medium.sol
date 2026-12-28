// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PartialNonceReplay {
    address public signer;
    mapping(address => uint256) public claimed;

    constructor(address signer_) {
        signer = signer_;
    }

    function claimWithProvidedNonce(
        address receiver,
        uint256 quantity,
        uint256 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 digest = keccak256(abi.encode(address(this), receiver, quantity, nonce));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");

        claimed[receiver] += quantity;
    }
}
