// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IUnrelatedMaxFeed { function read() external view returns (uint256); }

contract MaxUnrelatedQuantities {
    IUnrelatedMaxFeed public feed;
    uint256 public checkpoint;
    uint256 public left;
    uint256 public right;
    uint256 public reward;

    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }

    function settle() external {
        uint256 live = feed.read();
        checkpoint = max(live, checkpoint);
        uint256 unrelated = max(left, right);
        reward += unrelated - left;
    }
}
