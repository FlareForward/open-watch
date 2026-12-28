// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract DeadlineAndNonceGuarded {
    address public signer;
    mapping(address => uint256) public nonces;
    mapping(address => uint256) public credits;

    constructor(address signer_) {
        signer = signer_;
    }

    function executeBeforeDeadline(
        address user,
        uint256 amount,
        uint256 nonce,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(block.timestamp <= deadline, "expired");
        require(nonce == nonces[user]++, "bad nonce");

        bytes32 digest = keccak256(abi.encode(address(this), user, amount, nonce, deadline));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");

        credits[user] += amount;
    }
}
