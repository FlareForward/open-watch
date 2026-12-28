// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

struct PackedUserOperation { address sender; uint256 nonce; bytes callData; bytes paymasterAndData; bytes signature; }

interface IERC20 {
    function approve(address spender, uint256 amount) external returns (bool);
}

contract ExecutionOnlyApproval {
    address rewardsToken;

    function validateUserOp(PackedUserOperation calldata, bytes32, uint256) external pure returns (uint256) {
        return 0;
    }

    function execute(address spender) external {
        IERC20(rewardsToken).approve(spender, type(uint256).max);
    }
}
