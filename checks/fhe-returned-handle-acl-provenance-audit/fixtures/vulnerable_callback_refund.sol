// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Shape 2 (GHSA-29h2-jr22-frmh): ERC7984's transfer-with-callback path uses
// the `ebool` returned by the recipient's onConfidentialTransferReceived to
// drive refund logic, without checking that the recipient has ACL access
// to the ebool it returned.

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

contract ERC7984 {
    function _transferAndCall(address to, euint64 amount, bytes calldata data) internal {
        ebool success = IERC7984Receiver(to).onConfidentialTransferReceived(
            msg.sender,
            msg.sender,
            amount,
            data
        );
        _refundIfNotSuccess(success);
    }

    function _refundIfNotSuccess(ebool ok) internal {
        // refund logic omitted; branches on `ok` as if it were trusted,
        // without ever verifying ACL authorization on it.
    }
}
