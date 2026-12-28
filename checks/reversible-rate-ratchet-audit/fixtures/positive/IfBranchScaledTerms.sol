// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IObservationC {
    function inspect() external view returns (uint256);
}

contract IfBranchScaledTerms {
    IObservationC public source;
    uint256 public watermark = 1e18;
    mapping(address => uint256) public positions;
    mapping(address => uint256) public pending;

    function accrue(address user, uint256 prior) external {
        uint256 fresh = source.inspect();
        if (fresh > watermark) {
            watermark = fresh;
        }
        uint256 amount = positions[user] * watermark / 1e18 - positions[user] * prior / 1e18;
        pending[user] += amount;
    }
}
