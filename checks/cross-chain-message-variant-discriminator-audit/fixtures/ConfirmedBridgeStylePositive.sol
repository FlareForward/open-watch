// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface BridgeAssetA {
    function release(address recipient, uint256 amount) external;
}

interface ImportProofA {
    function check(bytes calldata proof, bytes32 root, bytes32 leaf) external view returns (bool);
}

contract ConfirmedBridgeStylePositive {
    uint32 public constant FLAG_PRIMARY = 1 << 0;
    uint32 public constant FLAG_SUPPLEMENTAL = 1 << 1;

    ImportProofA public verifier;
    bytes32 public committedRoot;

    struct CrossChainExport {
        uint32 flags;
        address asset;
        address recipient;
        uint256 amount;
        bytes32 transferHash;
    }

    function proveImports(bytes calldata proof, bytes calldata submittedExport) external {
        require(verifier.check(proof, committedRoot, keccak256(submittedExport)), "bad proof");
        CrossChainExport memory output = abi.decode(submittedExport, (CrossChainExport));
        require(output.transferHash != bytes32(0), "empty");
        BridgeAssetA(output.asset).release(output.recipient, output.amount);
    }
}
