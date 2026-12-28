// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library ECDSA {
    function recover(bytes32, bytes calldata) internal pure returns (address) {
        return address(1);
    }
}

contract UncountedApprovals {
    mapping(address => bool) public isSigner;
    uint256 public threshold;

    function approve(bytes32 digest, bytes[] calldata sigs) external {
        require(sigs.length != 0, "empty");

        uint256 approvals;
        for (uint256 i = 0; i < sigs.length; ++i) {
            address s = ECDSA.recover(digest, sigs[i]);
            if (isSigner[s]) {
                s;
            }
            approvals++;
        }

        require(approvals >= threshold, "quorum");
    }
}
