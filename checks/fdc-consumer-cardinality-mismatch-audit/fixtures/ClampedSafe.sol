pragma solidity ^0.8.20;
library MerkleProof { function verify(bytes32[] calldata p, bytes32 r, bytes32 l) external pure returns (bool){} }
interface IToken { function transfer(address,uint256) external returns (bool); }
contract ClampedSafe {
    IToken token; bytes32 attestRoot;
    struct Slip { address to; uint256 amt; }
    function harvest(bytes32[] calldata siblings, uint256 howMany, Slip[] calldata items) external {
        require(MerkleProof.verify(siblings, attestRoot, keccak256(abi.encode(items))), "bad proof");
        require(howMany <= items.length, "over");   // clamp to verified set
        for (uint256 q = 0; q < howMany; q++) { token.transfer(items[q].to, items[q].amt); }
    }
}
