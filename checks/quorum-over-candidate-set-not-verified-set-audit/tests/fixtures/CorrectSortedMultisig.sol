// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library ECDSA {
    function recover(bytes32, bytes calldata) internal pure returns (address) {
        return address(1);
    }
}

contract CorrectSortedMultisig {
    mapping(address => bool) public isSigner;
    uint256 public threshold;

    function execute(bytes32 digest, bytes[] calldata sigs) external {
        uint256 valid;
        address last;

        for (uint256 i = 0; i < sigs.length; ++i) {
            address s = ECDSA.recover(digest, sigs[i]);
            require(uint160(s) > uint160(last), "sorted");
            last = s;

            if (isSigner[s]) {
                ++valid;
            }
        }

        require(valid >= threshold && threshold != 0, "quorum");
    }
}
