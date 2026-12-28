// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MixedRecoveriesReplay {
    address public signer;
    mapping(address => uint256) public nonces;
    mapping(address => uint256) public credits;

    constructor(address signer_) {
        signer = signer_;
    }

    function executeMixed(
        address guardedUser,
        address replayUser,
        uint256 amount,
        uint256 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(nonce == nonces[guardedUser]++, "bad nonce");
        bytes32 guardedDigest = keccak256(abi.encode(address(this), guardedUser, amount, nonce));
        address guardedRecovered = ecrecover(guardedDigest, v, r, s);
        require(guardedRecovered == signer, "bad guarded signature");

        bytes32 replayDigest = keccak256(abi.encode(address(this), replayUser, amount));
        address replayRecovered = ecrecover(replayDigest, v, r, s);
        require(replayRecovered == signer, "bad replay signature");

        credits[replayUser] += amount;
    }
}
