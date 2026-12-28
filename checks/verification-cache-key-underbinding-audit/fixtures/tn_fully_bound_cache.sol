// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract FullyBoundVerificationCache {
    mapping(bytes32 => bool) public verified;

    function verifyClaim(
        bytes calldata proof,
        bytes32 commitment,
        address asset,
        address recipient
    ) external returns (bool) {
        bytes32 key = keccak256(abi.encode(proof, commitment, asset, recipient));
        if (verified[key]) {
            return true;
        }

        bool ok = ClaimVerifier.verifyClaim(proof, commitment, asset, recipient);
        if (ok) {
            verified[key] = true;
        }
        return ok;
    }
}

library ClaimVerifier {
    function verifyClaim(
        bytes calldata,
        bytes32,
        address,
        address
    ) internal pure returns (bool) {
        return true;
    }
}
