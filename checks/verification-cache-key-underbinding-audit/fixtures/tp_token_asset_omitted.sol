// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract TokenAssetOmittedCache {
    mapping(bytes32 => bool) internal proofOk;

    function verifyWithdrawal(
        bytes calldata proof,
        address token,
        address recipient,
        uint256 amount
    ) external returns (bool) {
        bytes32 key = keccak256(abi.encode(proof, recipient, amount));
        if (proofOk[key]) {
            return true;
        }

        bool ok = BridgeVerifier.verifyWithdrawal(proof, token, recipient, amount);
        if (ok) {
            proofOk[key] = true;
        }
        return ok;
    }
}

library BridgeVerifier {
    function verifyWithdrawal(
        bytes calldata,
        address,
        address,
        uint256
    ) internal pure returns (bool) {
        return true;
    }
}
