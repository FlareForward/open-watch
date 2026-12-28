// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SignedWithdrawal {
    struct Request {
        address to;
        uint256 amount;
        uint256 nonce;
        bytes32 requestId;
        bytes memo;
    }

    address public trustedSigner;
    mapping(bytes32 => bool) public usedDigest;

    function withdraw(Request calldata req, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(req.to, req.amount, req.nonce));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == trustedSigner, "bad signature");

        usedDigest[keccak256(abi.encode(req.requestId, req.memo))] = true;
    }
}
