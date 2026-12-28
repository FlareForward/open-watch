// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MismatchedUsedHashReplay {
    address public signer;
    mapping(bytes32 => bool) public usedDigests;
    mapping(address => uint256) public balances;

    constructor(address signer_) {
        signer = signer_;
    }

    function claimWithMismatchedConsumedHash(
        address receiver,
        uint256 amount,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 signedDigest = keccak256(abi.encode(address(this), receiver, amount));
        bytes32 unrelatedDigest = keccak256(abi.encodePacked(msg.sender, amount));
        address recovered = ecrecover(signedDigest, v, r, s);
        require(recovered == signer, "bad signature");

        require(!usedDigests[unrelatedDigest], "used digest");
        usedDigests[signedDigest] = true;
        balances[receiver] += amount;
    }
}
