// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes callData;
    bytes paymasterAndData;
    bytes signature;
}

interface IERC20 {
    function approve(address spender, uint256 amount) external returns (bool);
}

contract DirectValidationApproval {
    address assetToken;
    address approvalTarget;

    function validateUserOp(PackedUserOperation calldata userOp, bytes32, uint256) external returns (uint256) {
        IERC20(assetToken).approve(approvalTarget, type(uint256).max);
        return userOp.nonce;
    }
}
