// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library ECDSA {
    function recover(bytes32 hash, bytes memory signature) internal pure returns (address) {
        hash;
        signature;
        return address(0xBEEF);
    }
}

contract Eip712Negative {
    bytes32 internal constant TYPEHASH = keccak256("Order(string name,bytes data)");
    address public signer;

    function verifyOrder(string calldata name, bytes calldata data, bytes calldata signature) external view {
        bytes32 structHash = keccak256(
            abi.encodePacked(
                TYPEHASH,
                keccak256(bytes(name)),
                keccak256(data)
            )
        );
        address recovered = ECDSA.recover(structHash, signature);
        require(recovered == signer, "bad signature");
    }
}
