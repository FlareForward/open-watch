// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ITimerPair { function sync() external; }

contract TimerFeeBurn {
    mapping(address => uint256) public holdings;
    address public immutable market;
    address public treasury;
    uint256 public nextRun;

    constructor(address market_, address treasury_) {
        market = market_;
        treasury = treasury_;
    }

    function burnAccruedFee(uint256 amount) external {
        require(block.timestamp >= nextRun, "timer");
        nextRun = block.timestamp + 1 days;
        holdings[market] -= amount;
        holdings[treasury] += amount;
        ITimerPair(market).sync();
    }
}
