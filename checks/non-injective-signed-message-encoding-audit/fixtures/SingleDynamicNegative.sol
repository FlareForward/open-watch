// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SingleDynamicNegative {
    address public validator;

    function authorize(
        address account,
        uint256 nonce,
        string calldata memo,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external view {
        bytes32 digest = keccak256(abi.encodePacked(account, nonce, memo));
        address signer = ecrecover(digest, v, r, s);
        require(signer == validator, "bad signature");
    }
}
