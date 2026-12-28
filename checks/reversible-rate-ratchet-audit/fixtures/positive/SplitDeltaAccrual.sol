// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IObservationF {
    function observe() external view returns (uint256);
}

contract SplitDeltaAccrual {
    IObservationF public lens;
    uint256 public summit = 1e18;
    mapping(address => uint256) public exposure;
    mapping(address => uint256) public ledger;

    function realize(address user, uint256 beforeValue) external {
        uint256 current = lens.observe();
        summit = current > summit ? current : summit;
        uint256 gap = summit - beforeValue;
        ledger[user] += gap * exposure[user] / 1e18;
    }
}
