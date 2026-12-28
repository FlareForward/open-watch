// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ITransferRate { function rate() external view returns (uint256); }
interface ITransferSink { function pay(uint256 amount) external; }

contract SubtractionDeltaExternalCall {
    ITransferRate public source;
    ITransferSink public sink;
    uint256 public mark;

    function update() external {
        uint256 prior = mark;
        uint256 observed = source.rate();
        mark = observed > mark ? observed : mark;
        sink.pay(mark - prior);
    }
}
