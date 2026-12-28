// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface EventProofB {
    function accepts(bytes calldata proof, bytes calldata body) external view returns (bool);
}

contract ViewOrEventOnlyDecoderNegative {
    EventProofB public gate;

    event MessageSeen(uint8 kind, address recipient, uint256 amount);

    struct RelayMessage {
        uint8 kind;
        address recipient;
        uint256 amount;
    }

    function record(bytes calldata proof, bytes calldata body) external {
        require(gate.accepts(proof, body), "bad proof");
        RelayMessage memory message = abi.decode(body, (RelayMessage));
        emit MessageSeen(message.kind, message.recipient, message.amount);
    }

    function preview(bytes calldata proof, bytes calldata body) external view returns (uint256 amount) {
        require(gate.accepts(proof, body), "bad proof");
        RelayMessage memory message = abi.decode(body, (RelayMessage));
        return message.amount;
    }
}
