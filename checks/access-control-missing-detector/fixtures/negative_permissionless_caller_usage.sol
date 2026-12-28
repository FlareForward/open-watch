// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract OpenUsageLedger {
    mapping(address => uint256) public usageUnits;
    mapping(address => uint256) public lastTouch;
    mapping(address => uint256) public personalRateLimit;

    function recordUsage(uint256 units) external {
        require(units <= 100, "too many");
        usageUnits[msg.sender] += units;
        lastTouch[msg.sender] = block.number;
    }

    function clearUsage() external {
        usageUnits[msg.sender] = 0;
    }

    function setPersonalRateLimit(uint256 nextLimit) external {
        require(nextLimit <= 1_000, "too high");
        personalRateLimit[msg.sender] = nextLimit;
    }
}
