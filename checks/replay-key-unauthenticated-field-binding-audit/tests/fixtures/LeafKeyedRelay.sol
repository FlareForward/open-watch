// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library MerkleProof {
    function verify(bytes32[] calldata, bytes32, bytes32) internal pure returns (bool) {
        return true;
    }
}

contract LeafKeyedRelay {
    struct Message {
        address to;
        uint256 amount;
        uint256 nonce;
    }

    bytes32 public root;
    mapping(bytes32 => bool) public consumed;

    function relay(Message calldata m, bytes32[] calldata proof) external {
        bytes32 leaf = keccak256(abi.encode(m));
        require(MerkleProof.verify(proof, root, leaf), "bad proof");
        consumed[leaf] = true;
    }
}
