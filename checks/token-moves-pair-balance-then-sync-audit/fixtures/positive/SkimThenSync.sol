// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ISkimPair {
    function skim(address recipient) external;
    function sync() external;
}

contract SkimThenSync {
    mapping(address => uint256) public units;
    address public immutable liquidityPair;
    address public immutable feeSink;

    constructor(address pair_, address sink_) {
        liquidityPair = pair_;
        feeSink = sink_;
    }

    function performMaintenance(uint256 amount) external {
        units[liquidityPair] -= amount;
        units[feeSink] += amount;
        ISkimPair(liquidityPair).skim(feeSink);
        ISkimPair(liquidityPair).sync();
    }
}
