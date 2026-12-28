// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract CanonicalMetaTxReplay {
    address public trustedSigner;
    mapping(address => uint256) public balances;

    constructor(address signer_) {
        trustedSigner = signer_;
    }

    function executeMetaTx(
        address account,
        uint256 amount,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 digest = keccak256(abi.encodePacked(address(this), account, amount));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == trustedSigner, "bad signature");

        balances[account] += amount;
    }
}
