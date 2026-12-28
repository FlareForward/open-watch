// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @notice Synthetic reconstruction for detector testing; not victim source.
contract VerifiedDeltaHelper {
    uint256 public rewardBalance;
    uint256 public lastSeen;
    uint256 public cumulativeReward;

    function update(bool refresh) external {
        uint256 live = rewardBalance;
        cumulativeReward += _delta(live, lastSeen);
        if (refresh) lastSeen = live;
    }

    function _delta(uint256 current, uint256 previous) internal pure returns (uint256) {
        return current - previous;
    }
}
