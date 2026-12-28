// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract UnrelatedNonceStateReplay {
    address public signer;
    mapping(address => uint256) public auditNonces;
    mapping(address => uint256) public credits;

    constructor(address signer_) {
        signer = signer_;
    }

    function claimWithUnlinkedNonceState(
        address receiver,
        uint256 amount,
        uint256 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        auditNonces[msg.sender]++;

        bytes32 digest = keccak256(abi.encode(address(this), receiver, amount, nonce));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");

        credits[receiver] += amount;
    }
}
