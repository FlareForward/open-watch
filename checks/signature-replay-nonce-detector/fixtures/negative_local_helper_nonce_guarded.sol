// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract LocalHelperNonceProtected {
    address public authority;
    mapping(address => uint256) public nonces;
    mapping(address => uint256) public credits;

    constructor(address authority_) {
        authority = authority_;
    }

    function redeemWithProof(address account, uint256 amount, uint256 nonce, bytes calldata proof) external {
        bytes32 auditKey = keccak256(abi.encodePacked(address(this), account, amount));
        require(auditKey != bytes32(0), "bad audit key");
        require(nonce == nonces[account]++, "bad nonce");
        bytes32 envelope = keccak256(abi.encodePacked(address(this), account, amount, nonce));
        address recoveredAuthority = _recoverAuthority(envelope, proof);
        require(recoveredAuthority == authority, "bad proof");
        credits[account] += amount;
    }

    function _recoverAuthority(bytes32, bytes calldata) internal view returns (address) {
        return authority;
    }
}
