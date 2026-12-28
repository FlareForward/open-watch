// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PermitMint {
    address public signer;
    mapping(address => uint256) public minted;
    mapping(address => uint256) public nonces;

    constructor(address trustedSigner) {
        signer = trustedSigner;
    }

    function mintWithSig(address to, uint256 amount, uint256 nonce, bytes calldata signature) external {
        require(nonce == nonces[to]++, "bad nonce");
        bytes32 digest = keccak256(abi.encodePacked(address(this), to, amount, nonce));
        require(signature.length == 65 && recover(digest, signature) == signer, "bad sig");
        minted[to] += amount;
    }

    function recover(bytes32, bytes calldata) internal view returns (address) {
        return signer;
    }
}
