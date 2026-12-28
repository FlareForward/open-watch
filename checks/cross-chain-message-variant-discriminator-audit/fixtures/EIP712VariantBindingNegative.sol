// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library SignerB {
    function recover(bytes32 digest, bytes calldata signature) internal pure returns (address) {
        digest;
        signature;
        return address(1);
    }
}

interface BridgeAssetC {
    function release(address recipient, uint256 amount) external;
}

contract EIP712VariantBindingNegative {
    bytes32 public constant CLAIM_TYPEHASH =
        keccak256("Claim(uint8 category,address asset,address recipient,uint256 amount)");

    address public signer = address(1);

    struct Claim {
        uint8 category;
        address asset;
        address recipient;
        uint256 amount;
    }

    function execute(bytes calldata signature, bytes calldata encoded) external {
        Claim memory claim = abi.decode(encoded, (Claim));
        bytes32 digest = _hashTypedDataV4(
            keccak256(abi.encode(CLAIM_TYPEHASH, claim.category, claim.asset, claim.recipient, claim.amount))
        );
        require(SignerB.recover(digest, signature) == signer, "bad signature");
        BridgeAssetC(claim.asset).release(claim.recipient, claim.amount);
    }

    function _hashTypedDataV4(bytes32 structHash) internal pure returns (bytes32) {
        return structHash;
    }
}
