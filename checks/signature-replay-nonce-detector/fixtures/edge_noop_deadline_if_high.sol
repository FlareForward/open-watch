// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract NoopDeadlineIfReplay {
    address public signer;
    mapping(address => uint256) public credits;

    constructor(address signer_) {
        signer = signer_;
    }

    function claimWithNoopDeadlineIf(
        address receiver,
        uint256 amount,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (block.timestamp <= deadline) {
            amount = amount;
        }

        bytes32 digest = keccak256(abi.encode(address(this), receiver, amount, deadline));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");

        credits[receiver] += amount;
    }
}
