// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract DeadlineOnlyReplay {
    address public approver;
    mapping(address => uint256) public credits;

    constructor(address approver_) {
        approver = approver_;
    }

    function useBeforeExpiry(
        address beneficiary,
        uint256 value,
        uint256 expiresAt,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(block.timestamp <= expiresAt, "expired");

        bytes32 digest = keccak256(abi.encodePacked(address(this), beneficiary, value, expiresAt));
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == approver, "bad signature");

        credits[beneficiary] += value;
    }
}
