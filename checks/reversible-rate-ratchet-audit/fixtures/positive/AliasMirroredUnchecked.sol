// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IMirroredAliasFeed { function sample() external view returns (uint256); }

contract AliasMirroredUnchecked {
    IMirroredAliasFeed public feed;
    uint256 public marker = 1e18;
    uint256 public quantity;
    uint256 public proceeds;

    function realize() external {
        uint256 earlier = marker;
        uint256 fresh = feed.sample();
        unchecked {
            if (earlier < fresh) {
                marker = fresh;
                proceeds += (fresh - earlier) * quantity;
            }
        }
    }
}
