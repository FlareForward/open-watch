// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract MsgSenderSharedBalance {
    mapping(address => uint256) public lastActionBlock;
    uint256 public globalAccumulator;

    error SameBlock();

    modifier oncePerSenderPerBlock() {
        if (block.number <= lastActionBlock[msg.sender]) revert SameBlock();
        _;
        lastActionBlock[msg.sender] = block.number;
    }

    function rebalance(uint256 shares) external oncePerSenderPerBlock returns (uint256 payout) {
        uint256 sharedBalance = address(this).balance;
        globalAccumulator += shares;
        payout = sharedBalance / (shares + 1);
    }
}
