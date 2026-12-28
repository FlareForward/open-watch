// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library MerkleProof {
    function verify(bytes32[] calldata, bytes32, bytes32) internal pure returns (bool) {
        return true;
    }
}

contract ReceiptRelay {
    struct Message {
        address to;
        uint256 amount;
        uint256 nonce;
    }

    struct Proof {
        uint32 srcShardId;
        uint64 blockNum;
        bytes32[] proof;
    }

    bytes32 public root;
    mapping(bytes32 => bool) public spent;

    function relay(Message calldata m, Proof calldata p) external {
        bytes32 leaf = keccak256(abi.encode(m));
        require(MerkleProof.verify(p.proof, root, leaf), "bad proof");

        bytes32 replayKey = keccak256(abi.encode(p.srcShardId, p.blockNum, leaf));
        spent[replayKey] = true;
    }
}
