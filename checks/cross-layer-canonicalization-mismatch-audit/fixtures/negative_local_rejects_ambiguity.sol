// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract CanonicalReceiptReleaseControl {
    uint256 public constant NATIVE_SOURCE_ID = 900001;

    struct Receipt {
        uint256 slot;
        uint256 sourceId;
        address beneficiary;
        uint256 value;
    }

    function settle(Receipt[] calldata receipts) external {
        require(receipts.length == 1, "ambiguous receipt count");

        Receipt calldata receipt = receipts[0];
        require(receipt.slot == 0, "ambiguous receipt slot");
        require(receipt.sourceId == NATIVE_SOURCE_ID, "unsupported source");

        payable(receipt.beneficiary).transfer(receipt.value);
    }

    receive() external payable {}
}
