// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract BothBoundsNegative {
    struct OraclePacket {
        bytes32 market;
        int256 markPrice;
        uint256 reportTime;
        bytes signature;
    }

    struct Position {
        int256 entryPrice;
        uint256 size;
        int256 realizedPnl;
    }

    uint256 public maxAge = 30;
    mapping(bytes32 => uint256) public lastReportTime;
    mapping(bytes32 => mapping(address => Position)) public positions;

    function settleSafe(OraclePacket calldata packet) external {
        require(_verify(packet), "bad signer");
        uint256 ts = packet.reportTime;
        require(ts <= block.timestamp, "future report");
        require(block.timestamp - ts <= maxAge, "stale report");
        require(ts > lastReportTime[packet.market], "non-monotonic");
        lastReportTime[packet.market] = ts;

        Position storage position = positions[packet.market][msg.sender];
        int256 pnl = (packet.markPrice - position.entryPrice) * int256(position.size);
        position.realizedPnl += pnl;
    }

    function _verify(OraclePacket calldata) internal pure returns (bool) {
        return true;
    }
}
