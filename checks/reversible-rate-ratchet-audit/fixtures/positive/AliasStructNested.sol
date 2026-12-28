// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IStructAliasFeed { function observe() external view returns (uint256); }

contract AliasStructNested {
    struct Status { uint256 boundary; uint256 payout; }
    IStructAliasFeed public feed;
    Status internal status;
    uint256 public weight;

    function settle() external {
        uint256 saved = status.boundary;
        uint256 incoming = feed.observe();
        {
            if (incoming > saved) {
                { status.boundary = incoming; }
            }
        }
        status.payout += weight * (status.boundary - saved) / 1e18;
    }
}
