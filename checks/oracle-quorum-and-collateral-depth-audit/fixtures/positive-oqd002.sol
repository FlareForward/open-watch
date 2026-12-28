// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IInstantObservation {
    function read(address asset) external view returns (uint256);
}

interface ISettlementAction {
    function seize(address account, uint256 units) external;
}

contract OneBlockSettlement {
    IInstantObservation public observation;
    ISettlementAction public settlement;
    mapping(address => uint256) public lastAccepted;

    constructor(IInstantObservation o, ISettlementAction s) {
        observation = o;
        settlement = s;
    }

    function execute(address asset, address account, uint256 debt, uint256 pledged) external {
        uint256 current = observation.read(asset);
        lastAccepted[asset] = current;
        require(pledged * current < debt, "healthy");
        settlement.seize(account, pledged);
    }
}
