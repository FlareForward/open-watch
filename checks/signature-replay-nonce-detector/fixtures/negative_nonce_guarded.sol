// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract NonceGuardedMetaTx {
    address public signer;
    mapping(address => uint256) public balances;
    mapping(address => uint256) public nonces;

    constructor(address signer_) {
        signer = signer_;
    }

    function executeWithNonce(
        address account,
        uint256 amount,
        uint256 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(nonce == nonces[account]++, "bad nonce");

        bytes32 digest = keccak256(abi.encodePacked(address(this), account, amount, nonce));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");

        balances[account] += amount;
    }
}
