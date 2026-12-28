// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ReleaseGateC {
    function okToRelease(bytes calldata envelope) external view returns (bool);
}

interface AssetRailC {
    function move(address recipient, uint256 amount) external;
}

contract OkToReleaseVerifierPositive {
    uint8 public constant KIND_PRIMARY = 1;
    uint8 public constant KIND_SIDE = 2;

    ReleaseGateC public gate;

    struct Envelope {
        uint8 kind;
        address asset;
        address recipient;
        uint256 amount;
    }

    function release(bytes calldata envelope) external {
        bool allowed = gate.okToRelease(envelope);
        require(allowed, "blocked");
        Envelope memory decoded = abi.decode(envelope, (Envelope));
        AssetRailC(decoded.asset).move(decoded.recipient, decoded.amount);
    }
}
