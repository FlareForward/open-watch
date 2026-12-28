// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract VulnerableEscapeHatch {
    mapping(uint256 => bool) public spent;

    function escapeHatch(bytes calldata proofData, uint256 assetId, uint256 publicOutput) external {
        require(verifyProof(proofData), "bad proof");

        address outputOwner;
        assembly {
            outputOwner := mload(add(proofData.offset, 0x160))
        }

        spent[assetId] = true;
        withdraw(publicOutput, outputOwner, assetId);
    }

    function verifyProof(bytes calldata proofData) internal pure returns (bool) {
        return proofData.length >= 0x180;
    }

    function withdraw(uint256 amount, address outputOwner, uint256 assetId) internal {
        amount;
        assetId;
        payable(outputOwner).call{value: address(this).balance}("");
    }
}
