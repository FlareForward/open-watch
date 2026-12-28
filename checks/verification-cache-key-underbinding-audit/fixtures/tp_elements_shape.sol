// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract ElementsShapeRangeProofCache {
    mapping(bytes32 => bool) public rangeProofCache;

    function verifyRangeProof(
        bytes calldata proof,
        bytes32 commitment,
        bytes32 assetCommitment,
        bytes calldata scriptPubKey
    ) external returns (bool) {
        bytes32 entry = keccak256(abi.encode(proof, commitment));
        if (rangeProofCache[entry]) return true;

        bool ok = RangeProofVerifier.verifyRangeProof(
            proof,
            commitment,
            assetCommitment,
            scriptPubKey
        );
        if (ok) {
            rangeProofCache[entry] = true;
        }
        return ok;
    }
}

library RangeProofVerifier {
    function verifyRangeProof(
        bytes calldata,
        bytes32,
        bytes32,
        bytes calldata
    ) internal pure returns (bool) {
        return true;
    }
}
