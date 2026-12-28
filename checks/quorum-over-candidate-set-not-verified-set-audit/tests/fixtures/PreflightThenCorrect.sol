// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library ECDSA {
    function recover(bytes32, bytes calldata) internal pure returns (address) {
        return address(1);
    }
}

contract PreflightThenCorrect {
    mapping(address => bool) public isSigner;
    uint256 public threshold;

    function execute(bytes32 digest, bytes[] calldata sigs) external {
        require(sigs.length >= threshold, "preflight");

        uint256 valid;
        for (uint256 i = 0; i < sigs.length; ++i) {
            address signer = ECDSA.recover(digest, sigs[i]);
            if (signer != address(0) && isSigner[signer]) {
                ++valid;
            }
        }

        require(valid >= threshold && threshold != 0, "quorum");
    }
}
