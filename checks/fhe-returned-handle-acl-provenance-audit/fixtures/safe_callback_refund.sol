// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Same shape as vulnerable_callback_refund.sol, but with an ACL/authorization
// check on the returned ebool inserted BEFORE it drives refund logic.

type euint64 is uint256;
type ebool is uint256;

interface IERC7984Receiver {
    function onConfidentialTransferReceived(
        address keeper,
        address from,
        euint64 amount,
        bytes calldata data
    ) external returns (ebool);
}

library FHE {
    function isSenderAllowed(ebool handle) internal view returns (bool) {}
}

contract ERC7984 {
    function _transferAndCall(address to, euint64 amount, bytes calldata data) internal {
        ebool success = IERC7984Receiver(to).onConfidentialTransferReceived(
            msg.sender,
            msg.sender,
            amount,
            data
        );
        require(FHE.isSenderAllowed(success), "recipient not ACL-authorized on returned ebool");
        _refundIfNotSuccess(success);
    }

    function _refundIfNotSuccess(ebool ok) internal {
        // refund logic omitted
    }
}
