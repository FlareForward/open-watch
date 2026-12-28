// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Like {
    function safeTransfer(address to, uint256 amount) external;
}

contract PositiveRecipientBinding {
    struct Deposit {
        address owner;
        uint256 amount;
        bool claimed;
    }

    IERC20Like public immutable token;
    mapping(bytes32 => Deposit) public deposits;

    constructor(IERC20Like token_) {
        token = token_;
    }

    function claim(bytes32 claimId, bytes calldata proof) external {
        Deposit storage deposit = deposits[claimId];
        require(_verifyProof(proof, claimId, deposit.amount), "bad proof");
        require(deposit.owner != address(0), "unknown claim");
        require(!deposit.claimed, "claimed");

        deposit.claimed = true;
        token.safeTransfer(deposit.owner, deposit.amount);
    }

    function _verifyProof(bytes calldata, bytes32, uint256) internal pure returns (bool) {
        return true;
    }
}
