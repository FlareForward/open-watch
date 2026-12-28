// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract ReplayGuardHitRejects {
    mapping(bytes32 => bool) public used;

    function consumeProof(
        bytes calldata proof,
        address token,
        address recipient,
        uint256 amount
    ) external returns (bool) {
        bytes32 key = keccak256(abi.encode(proof, token, recipient, amount));
        require(!used[key], "already used");

        bool ok = SpendVerifier.verifySpend(proof, token, recipient, amount);
        require(ok, "bad proof");
        used[key] = true;
        return true;
    }
}

library SpendVerifier {
    function verifySpend(
        bytes calldata,
        address,
        address,
        uint256
    ) internal pure returns (bool) {
        return true;
    }
}
