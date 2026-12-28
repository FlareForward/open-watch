// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract VulnerableVoucherGeneralization {
    mapping(address => uint256) public rewardUnits;

    error CountMismatch();

    function redeem(
        uint256[] calldata ticketCodes,
        uint256[] calldata prizeCodes,
        uint256 reward
    ) external {
        int256 tally;

        for (uint256 left = 0; left < ticketCodes.length; ++left) {
            if (ticketCodes[left] > 1000) {
                tally += 1;
            }
        }

        for (uint256 right = 0; right < prizeCodes.length; ++right) {
            if (prizeCodes[right] > 1000) {
                tally -= 1;
            }
        }

        if (tally != 0) revert CountMismatch();
        issueReward(msg.sender, reward);
    }

    function issueReward(address account, uint256 reward) internal {
        rewardUnits[account] += reward;
    }
}
