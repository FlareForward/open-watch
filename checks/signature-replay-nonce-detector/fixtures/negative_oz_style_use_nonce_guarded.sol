// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract OzStyleUseNonceGuarded {
    address public signer;
    mapping(address => uint256) private _nonces;
    mapping(address => uint256) public credits;

    constructor(address signer_) {
        signer = signer_;
    }

    function executeWithConsumedNonce(
        address owner,
        address receiver,
        uint256 amount,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        uint256 nonce = _useNonce(owner);
        bytes32 digest = keccak256(abi.encode(address(this), owner, receiver, amount, nonce));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");

        credits[receiver] += amount;
    }

    function nonces(address owner) external view returns (uint256) {
        return _nonces[owner];
    }

    function _useNonce(address owner) internal returns (uint256 current) {
        current = _nonces[owner];
        _nonces[owner] = current + 1;
    }
}
