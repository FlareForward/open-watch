// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MismatchedNonceSlotReplay {
    address public signer;
    mapping(address => uint256) public nonces;
    mapping(address => uint256) public credits;

    constructor(address signer_) {
        signer = signer_;
    }

    function claimWithWrongNonceSlot(
        address user,
        address receiver,
        uint256 amount,
        uint256 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(nonce == nonces[user], "bad nonce");
        nonces[msg.sender]++;

        bytes32 digest = keccak256(abi.encode(address(this), user, receiver, amount, nonce));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");

        credits[receiver] += amount;
    }
}
