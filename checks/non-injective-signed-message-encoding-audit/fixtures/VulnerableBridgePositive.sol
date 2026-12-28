// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract VulnerableBridgePositive {
    address public validator;

    constructor(address validator_) {
        validator = validator_;
    }

    function withdraw(
        bytes calldata recipientBytes,
        bytes calldata amountBytes,
        bytes calldata chainBytes,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 digest = keccak256(abi.encodePacked(recipientBytes, amountBytes, chainBytes));
        address signer = ecrecover(digest, v, r, s);
        require(signer == validator, "bad bridge signature");
    }
}
