// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IFdcVerification {
    function verifyAttestation(bytes32[] calldata trail, bytes32 anchor, bytes32[] calldata observations) external view returns (bool);
}

interface IReceiptMinter {
    function mint(address to, uint256 amount) external;
}

contract FlareAttestationBatchConsumer {
    struct AttestationEnvelope {
        bytes32 anchor;
        bytes32[] trail;
        bytes32[] observations;
        uint256 itemsToApply;
    }

    IFdcVerification public immutable fdc;
    IReceiptMinter public immutable receipt;
    mapping(address => uint256) public applied;

    constructor(IFdcVerification verifier, IReceiptMinter token) {
        fdc = verifier;
        receipt = token;
    }

    function redeemBatch(AttestationEnvelope calldata envelope) external {
        require(fdc.verifyAttestation(envelope.trail, envelope.anchor, envelope.observations), "bad attestation");

        for (uint256 cursor = 0; cursor < envelope.itemsToApply; ++cursor) {
            uint256 units = uint256(envelope.observations[cursor]);
            _pushCredit(msg.sender, units);
            receipt.mint(msg.sender, units);
        }
    }

    function _pushCredit(address account, uint256 units) internal {
        applied[account] += units;
    }
}
