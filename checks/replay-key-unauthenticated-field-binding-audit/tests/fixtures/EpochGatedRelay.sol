// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library MerkleProof {
    function verify(bytes32[] calldata, bytes32, bytes32) internal pure returns (bool) {
        return true;
    }
}

contract EpochGatedRelay {
    struct Header {
        uint32 srcShardId;
        uint64 blockNum;
        bytes32 receiptsRoot;
    }

    struct Receipt {
        address to;
        uint256 amount;
        uint256 nonce;
    }

    struct Proof {
        uint32 srcShardId;
        uint64 blockNum;
        bytes32[] proof;
    }

    bool public replayFixEnabled;
    bytes32 public trustedRoot;
    mapping(bytes32 => bool) public consumed;

    function relay(Header calldata header, Receipt calldata receipt, Proof calldata proof) external {
        bytes32 leaf = keccak256(abi.encode(header, receipt));
        require(MerkleProof.verify(proof.proof, trustedRoot, leaf), "bad proof");

        if (replayFixEnabled) {
            bytes32 strictKey = keccak256(abi.encode(leaf));
            consumed[strictKey] = true;
        } else {
            bytes32 weakKey = keccak256(abi.encode(proof.srcShardId, proof.blockNum, leaf));
            consumed[weakKey] = true;
        }
    }
}
