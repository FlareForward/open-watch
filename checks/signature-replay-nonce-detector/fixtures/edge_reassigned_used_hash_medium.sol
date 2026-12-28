// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract ReassignedUsedHashReplay {
    address public signer;
    mapping(bytes32 => bool) public usedDigests;
    mapping(address => uint256) public credits;

    constructor(address signer_) {
        signer = signer_;
    }

    function claimAfterDigestReassignment(
        address receiver,
        uint256 amount,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 digest = keccak256(abi.encode(address(this), receiver, amount));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");
        require(!usedDigests[digest], "used digest");

        digest = keccak256(abi.encodePacked(msg.sender, amount));
        usedDigests[digest] = true;
        credits[receiver] += amount;
    }
}
