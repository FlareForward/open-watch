// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CallerScopedNullifier {
    address public signer;
    mapping(bytes32 => bool) public nullifierUsed;

    function claim(uint256 verifiedNonce, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(verifiedNonce, amount));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");

        nullifierUsed[keccak256(abi.encode(msg.sender, verifiedNonce))] = true;
    }
}
