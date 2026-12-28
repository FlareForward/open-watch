// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract UsedHashGuardedClaim {
    address public signer;
    mapping(bytes32 => bool) public usedDigests;
    mapping(address => uint256) public payouts;

    constructor(address signer_) {
        signer = signer_;
    }

    function claimOnce(
        address recipient,
        uint256 amount,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 digest = keccak256(abi.encode(address(this), recipient, amount));
        address recovered = ecrecover(_ethSignedDigest(digest), v, r, s);
        require(recovered == signer, "bad signature");
        require(!usedDigests[digest], "used digest");

        usedDigests[digest] = true;
        payouts[recipient] += amount;
    }

    function _ethSignedDigest(bytes32 digest) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
    }
}
