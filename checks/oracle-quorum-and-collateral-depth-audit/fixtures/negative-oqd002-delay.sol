// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IDelayedObservation {
    function read(address asset) external view returns (uint256);
}

interface IDelayedSettlement {
    function seize(address account, uint256 units) external;
}

contract DelayedSettlement {
    IDelayedObservation public observation;
    IDelayedSettlement public settlement;
    mapping(address => uint256) public accepted;
    mapping(address => uint256) public acceptedAt;

    function execute(address asset, address account, uint256 debt, uint256 pledged) external {
        require(block.timestamp >= acceptedAt[asset] + 30 minutes, "delay");
        uint256 current = observation.read(asset);
        accepted[asset] = current;
        acceptedAt[asset] = block.timestamp;
        require(pledged * current < debt, "healthy");
        settlement.seize(account, pledged);
    }
}
