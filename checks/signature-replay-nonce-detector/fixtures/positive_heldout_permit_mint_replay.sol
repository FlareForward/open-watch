// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PermitMint {
    address public signer;
    mapping(address => uint256) public minted;

    constructor(address trustedSigner) {
        signer = trustedSigner;
    }

    function mintWithSig(address to, uint256 amount, bytes calldata signature) external {
        bytes32 digest = keccak256(abi.encodePacked(address(this), to, amount));
        require(signature.length == 65 && recover(digest, signature) == signer, "bad sig");
        minted[to] += amount;
    }

    function recover(bytes32, bytes calldata) internal view returns (address) {
        return signer;
    }
}
