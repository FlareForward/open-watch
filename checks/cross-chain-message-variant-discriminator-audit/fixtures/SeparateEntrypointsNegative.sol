// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ProofGateB {
    function accepts(bytes calldata proof, bytes calldata body) external view returns (bool);
}

interface BridgeAssetE {
    function release(address recipient, uint256 amount) external;
}

contract SeparateEntrypointsNegative {
    ProofGateB public gate;

    struct PrimaryMessage {
        address asset;
        address recipient;
        uint256 amount;
    }

    struct SupplementalMessage {
        bytes32 memo;
        uint256 observed;
    }

    event SupplementalSeen(bytes32 memo, uint256 observed);

    function acceptPrimary(bytes calldata proof, bytes calldata body) external {
        require(gate.accepts(proof, body), "bad proof");
        PrimaryMessage memory primary = abi.decode(body, (PrimaryMessage));
        BridgeAssetE(primary.asset).release(primary.recipient, primary.amount);
    }

    function acceptSupplemental(bytes calldata proof, bytes calldata body) external {
        require(gate.accepts(proof, body), "bad proof");
        SupplementalMessage memory supplemental = abi.decode(body, (SupplementalMessage));
        emit SupplementalSeen(supplemental.memo, supplemental.observed);
    }
}
