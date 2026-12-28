// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract UnsignedDeadlineReplay {
    address public signer;
    mapping(address => uint256) public credits;

    constructor(address signer_) {
        signer = signer_;
    }

    function claimWithUnsignedExpiry(
        address receiver,
        uint256 amount,
        uint256 expiresAt,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(block.timestamp <= expiresAt, "expired");

        bytes32 digest = keccak256(abi.encode(address(this), receiver, amount));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");

        credits[receiver] += amount;
    }
}
