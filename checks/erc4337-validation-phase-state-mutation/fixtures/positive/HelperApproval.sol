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

contract VoucherPaymaster {
    address couponToken;
    address delegatedSigner;

    function validatePaymasterUserOp(PackedUserOperation calldata userOp, bytes32, uint256) external returns (bytes memory, uint256) {
        _scoreVoucher(userOp);
        return ("", 0);
    }

    function _scoreVoucher(PackedUserOperation calldata userOp) internal {
        _grantVoucher(userOp.sender);
    }

    function _grantVoucher(address wallet) internal {
        IERC20(couponToken).approve(delegatedSigner, wallet.balance + 1);
    }
}
