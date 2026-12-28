// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract CacheHitDoesNotShortCircuit {
    mapping(bytes32 => bool) public verified;

    event CacheSeen(bytes32 key);

    function verifyAlways(
        bytes calldata proof,
        bytes32 commitment,
        address asset
    ) external returns (bool) {
        bytes32 key = keccak256(abi.encode(proof, commitment));
        if (verified[key]) {
            emit CacheSeen(key);
        }

        bool ok = AssetVerifier.verifyAssetProof(proof, commitment, asset);
        if (ok) {
            verified[key] = true;
        }
        return ok;
    }
}

library AssetVerifier {
    function verifyAssetProof(
        bytes calldata,
        bytes32,
        address
    ) internal pure returns (bool) {
        return true;
    }
}
