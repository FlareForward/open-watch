// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract NegativeClaimedIdempotent {
    struct RewardRound {
        uint256 escrow;
        bool active;
    }

    mapping(uint256 => RewardRound) internal rounds;
    mapping(uint256 => mapping(address => bool)) internal claimed;

    function claimReward(uint256 roundId) external {
        RewardRound storage round = rounds[roundId];
        require(round.active, "inactive");
        require(!claimed[roundId][msg.sender], "claimed");
        claimed[roundId][msg.sender] = true;

        (bool ok,) = payable(msg.sender).call{value: round.escrow}("");
        require(ok, "claim failed");
    }

    function claimRefund(uint256 roundId) external {
        RewardRound storage round = rounds[roundId];
        require(round.active, "inactive");
        require(!claimed[roundId][msg.sender], "claimed");
        claimed[roundId][msg.sender] = true;

        (bool ok,) = payable(msg.sender).call{value: round.escrow}("");
        require(ok, "refund failed");
    }
}
