// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface DomainProofB {
    function accepts(bytes calldata proof, bytes32 root, bytes32 leaf) external view returns (bool);
}

interface BridgeAssetB {
    function release(address recipient, uint256 amount) external;
}

contract DistinctDomainBindingNegative {
    bytes32 public constant PRIMARY_MESSAGE_DOMAIN = keccak256("PRIMARY_MESSAGE_DOMAIN");

    DomainProofB public verifier;
    bytes32 public primaryRoot;

    struct Envelope {
        uint8 variant;
        address asset;
        address recipient;
        uint256 amount;
    }

    function consumePrimary(bytes calldata proof, bytes calldata packet) external {
        require(
            verifier.accepts(proof, primaryRoot, keccak256(abi.encodePacked(PRIMARY_MESSAGE_DOMAIN, packet))),
            "bad proof"
        );
        Envelope memory envelope = abi.decode(packet, (Envelope));
        BridgeAssetB(envelope.asset).release(envelope.recipient, envelope.amount);
    }
}
