// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IGuardedObservation {
    function read(address asset) external view returns (uint256);
}

interface IGuardedSettlement {
    function seize(address account, uint256 units) external;
}

contract PreviousValueGuard {
    IGuardedObservation public observation;
    IGuardedSettlement public settlement;
    mapping(address => uint256) public accepted;

    function execute(address asset, address account, uint256 debt, uint256 pledged) external {
        uint256 previous = accepted[asset];
        uint256 current = observation.read(asset);
        require(current >= previous ? current - previous <= previous / 20 : previous - current <= previous / 20, "jump");
        accepted[asset] = current;
        require(pledged * current < debt, "healthy");
        settlement.seize(account, pledged);
    }
}
