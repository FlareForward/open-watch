// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract VulnerableCanonicalizationVault {
    uint256 public constant NATIVE_ASSET_GUID = 123456;

    struct Commitment {
        uint256 outputIndex;
        uint256 assetGuid;
        address recipient;
        uint256 amount;
    }

    mapping(address => uint256) public releasedNative;

    function release(bytes calldata payload) external {
        Commitment[] memory commitments = abi.decode(payload, (Commitment[]));
        require(commitments.length > 0, "empty");

        // Vulnerable: same outputIndex can appear more than once. This relay silently
        // reads the first entry while another client may canonicalize the last entry.
        Commitment memory selected = commitments[0];

        if (selected.outputIndex == 0 && selected.assetGuid == NATIVE_ASSET_GUID) {
            releasedNative[selected.recipient] += selected.amount;
            payable(selected.recipient).transfer(selected.amount);
        }
    }

    receive() external payable {}
}
