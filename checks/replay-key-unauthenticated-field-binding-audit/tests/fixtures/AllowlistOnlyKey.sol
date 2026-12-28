// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract AllowlistOnlyKey {
    struct CallerScope {
        address account;
    }

    address public signer;
    CallerScope public allowlistedScope;
    mapping(bytes32 => bool) public nullifierUsed;

    function claim(
        CallerScope calldata allowlistedScope,
        uint256 signedNonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 digest = keccak256(abi.encode(signedNonce));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");

        // Controls the allowlisted-operand guard: the only key operand has a state-var root.
        bytes32 replayKey = keccak256(abi.encode(allowlistedScope.account));
        nullifierUsed[replayKey] = true;
    }
}
