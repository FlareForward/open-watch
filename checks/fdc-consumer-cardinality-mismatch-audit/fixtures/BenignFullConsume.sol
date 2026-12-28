// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library MerkleProof {
    function verify(bytes32[] calldata, bytes32, bytes32) internal pure returns (bool) {
        return true;
    }
}

interface IBenignToken {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract BenignFullConsume {
    IBenignToken public immutable token;
    mapping(address => uint256) public settled;

    constructor(IBenignToken asset) {
        token = asset;
    }

    function applyAll(bytes32 root, bytes32[] calldata proof, bytes32[] calldata leaves) external {
        require(MerkleProof.verify(proof, root, keccak256(abi.encode(leaves))), "bad proof");

        for (uint256 i = 0; i < leaves.length; ++i) {
            uint256 amount = uint256(leaves[i]);
            settled[msg.sender] += amount;
            require(token.transfer(msg.sender, amount), "transfer failed");
        }
    }
}
