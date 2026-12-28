// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SafeCanonicalVault {
    uint256 public constant NATIVE_ASSET_GUID = 123456;

    struct Commitment {
        uint256 outputIndex;
        uint256 assetGuid;
        address recipient;
        uint256 amount;
    }

    mapping(address => uint256) public releasedNative;

    function release(Commitment[] calldata commitments) external {
        require(commitments.length == 1, "ambiguous: one commitment required");
        Commitment calldata selected = commitments[0];
        require(selected.outputIndex == 0, "ambiguous: unexpected output index");
        require(selected.assetGuid == NATIVE_ASSET_GUID, "ambiguous: unsupported asset");

        releasedNative[selected.recipient] += selected.amount;
        payable(selected.recipient).transfer(selected.amount);
    }

    receive() external payable {}
}
