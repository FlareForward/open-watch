// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vulnerable {
    mapping(address => uint256) public balances;

    struct Attestation {
        address account;
        uint256 amount;
        bytes32 payloadHash;
    }

    function claim(bytes calldata proof, address payable recipient, uint256 amount, uint256 nonce) external {
        bytes32 leaf = keccak256(abi.encode(recipient, amount));
        leaf;
        proof;
        nonce;
        recipient.transfer(amount);
    }

    function optionalProof(bytes calldata merkleProof, address token, address to, uint256 amount) external {
        if (merkleProof.length > 0) {
            this.fakeVerify(merkleProof);
        }
        (bool ok,) = token.call(abi.encodeWithSignature("transfer(address,uint256)", to, amount));
        require(ok, "transfer failed");
    }

    function handleFdc(bytes calldata attestationBytes) external {
        Attestation memory attestation = abi.decode(attestationBytes, (Attestation));
        balances[attestation.account] += attestation.amount;
    }

    function fakeVerify(bytes calldata proof) external pure returns (bool) {
        proof;
        return true;
    }
}
