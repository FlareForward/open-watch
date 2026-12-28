// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IQuorumMember {
    function observe(address asset) external view returns (uint256);
}

contract BoundedConsensus {
    IQuorumMember[] public members;

    function value(address asset) external view returns (uint256 total) {
        uint256 low = type(uint256).max;
        uint256 high;
        for (uint256 i; i < members.length; ++i) {
            uint256 sample = members[i].observe(asset);
            total += sample;
            if (sample < low) low = sample;
            if (sample > high) high = sample;
        }
        require(members.length >= 3, "quorum");
        require(high - low <= low / 10, "spread");
        return total / members.length;
    }
}
