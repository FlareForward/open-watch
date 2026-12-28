// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract CrossLayerCanonicalizationMismatchPositive {
    uint256 public constant NATIVE_ASSET_GUID = 123456;

    struct Commitment {
        uint256 outputIndex;
        uint256 assetGuid;
        address recipient;
        uint256 amount;
    }

    function release(bytes calldata payload) external {
        Commitment[] memory commitments = abi.decode(payload, (Commitment[]));
        Commitment memory selected = commitments[0];

        if (selected.outputIndex == 0 && selected.assetGuid == NATIVE_ASSET_GUID) {
            payable(selected.recipient).transfer(selected.amount);
        }
    }

    receive() external payable {}
}
