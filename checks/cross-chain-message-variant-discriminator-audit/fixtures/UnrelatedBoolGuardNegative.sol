// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface UnrelatedGateC {
    function endorses(bytes calldata stamp) external view returns (bool);
}

interface ValueRailC {
    function release(address recipient, uint256 amount) external;
}

contract UnrelatedBoolGuardNegative {
    enum PacketKind {
        Primary,
        Side
    }

    UnrelatedGateC public gate;

    struct Packet {
        PacketKind kind;
        address asset;
        address recipient;
        uint256 amount;
    }

    function consume(bytes calldata stamp, bytes calldata body) external {
        require(gate.endorses(stamp), "not approved");
        Packet memory packet = abi.decode(body, (Packet));
        ValueRailC(packet.asset).release(packet.recipient, packet.amount);
    }
}
