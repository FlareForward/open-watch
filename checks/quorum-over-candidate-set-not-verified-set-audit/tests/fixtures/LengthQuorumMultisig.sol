// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library ECDSA {
    function recover(bytes32, bytes calldata) internal pure returns (address) {
        return address(1);
    }
}

contract LengthQuorumMultisig {
    uint256 public threshold;

    function execute(bytes32 digest, bytes[] calldata sigs) external {
        require(sigs.length != 0, "empty");
        require(sigs.length >= threshold, "quorum");

        for (uint256 i = 0; i < sigs.length; ++i) {
            address recovered = ECDSA.recover(digest, sigs[i]);
            recovered;
        }
    }
}
