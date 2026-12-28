// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract UnresolvableKeyBuilder {
    mapping(bytes32 => bool) public verified;

    function verifyWithHelperKey(
        bytes calldata proof,
        address asset,
        uint256 amount
    ) external returns (bool) {
        bytes32 key = _buildKeySomewhereElse(proof);
        if (verified[key]) {
            return true;
        }

        bool ok = HelperVerifier.verifyHelperProof(proof, asset, amount);
        if (ok) {
            verified[key] = true;
        }
        return ok;
    }

    function _buildKeySomewhereElse(bytes calldata proof) internal pure returns (bytes32) {
        return keccak256(proof);
    }
}

library HelperVerifier {
    function verifyHelperProof(
        bytes calldata,
        address,
        uint256
    ) internal pure returns (bool) {
        return true;
    }
}
