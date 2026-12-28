// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SilentLoopReceiptReleaseControl {
    uint256 public constant NATIVE_SOURCE_ID = 900001;

    struct Receipt {
        uint256 slot;
        uint256 sourceId;
        address beneficiary;
        uint256 value;
    }

    function settle(bytes calldata envelope) external {
        Receipt[] memory receipts = abi.decode(envelope, (Receipt[]));

        for (uint256 i = 0; i < receipts.length; i++) {
            Receipt memory receipt = receipts[i];
            if (receipt.slot == 0 && receipt.sourceId == NATIVE_SOURCE_ID) {
                payable(receipt.beneficiary).transfer(receipt.value);
                break;
            }
        }
    }

    receive() external payable {}
}
