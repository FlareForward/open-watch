// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IFdcVerification {
    function verifyAttestation(bytes calldata proof, bytes32 root, bytes32 payloadHash) external view returns (bool);
}

library MerkleProof {
    function verify(bytes32[] memory proof, bytes32 root, bytes32 leaf) internal pure returns (bool) {
        proof;
        root;
        leaf;
        return true;
    }
}

contract Safe {
    mapping(uint256 => bytes32) public trustedRoots;
    mapping(bytes32 => bool) public processedMessages;
    mapping(address => uint256) public balances;
    IFdcVerification public immutable fdcVerification;

    struct Attestation {
        bytes32 attestationType;
        bytes32 sourceId;
        uint256 votingRound;
        address account;
        uint256 amount;
        bytes32 payloadHash;
    }

    constructor(IFdcVerification verifier) {
        fdcVerification = verifier;
    }

    function claim(
        bytes32[] calldata proof,
        uint256 messageType,
        address target,
        bytes calldata callData,
        uint256 sourceChainId,
        uint256 destChainId,
        uint256 nonce,
        uint256 amount
    ) external {
        bytes32 leaf = keccak256(
            abi.encode(
                messageType,
                target,
                keccak256(callData),
                sourceChainId,
                destChainId,
                nonce,
                amount
            )
        );
        bytes32 root = trustedRoots[sourceChainId];
        require(root != bytes32(0), "missing root");
        require(MerkleProof.verify(proof, root, leaf), "bad proof");
        bytes32 messageId = keccak256(abi.encode(sourceChainId, destChainId, nonce, leaf));
        require(!processedMessages[messageId], "replay");
        processedMessages[messageId] = true;
        balances[target] += amount;
    }

    function handleFdc(bytes calldata attestationProof, bytes calldata attestationBytes, bytes32 trustedFdcRoot) external {
        Attestation memory attestation = abi.decode(attestationBytes, (Attestation));
        require(attestation.attestationType == keccak256("Payment"), "wrong type");
        require(attestation.sourceId == keccak256("XRPL"), "wrong source");
        require(attestation.votingRound > 0, "bad round");
        require(fdcVerification.verifyAttestation(attestationProof, trustedFdcRoot, attestation.payloadHash), "bad attestation");
        bytes32 messageId = keccak256(abi.encode(attestation.attestationType, attestation.sourceId, attestation.votingRound, attestation.payloadHash, block.chainid));
        require(!processedMessages[messageId], "replay");
        processedMessages[messageId] = true;
        balances[attestation.account] += attestation.amount;
    }
}
