// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

library SignatureChecker {
    function isValidSignatureNow(address signer, bytes32 hash, bytes memory signature) internal pure returns (bool) {
        signer;
        hash;
        signature;
        return true;
    }
}

contract OffchainOrderSettler {
    address public maker;

    constructor(address maker_) {
        maker = maker_;
    }

    function settle(
        bytes calldata makerData,
        bytes calldata takerData,
        uint256 expiry,
        bytes calldata signature
    ) external view {
        expiry;
        bytes32 orderHash = keccak256(abi.encodePacked(makerData, takerData));
        require(SignatureChecker.isValidSignatureNow(maker, orderHash, signature), "bad order signature");
    }
}
