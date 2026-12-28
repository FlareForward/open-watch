// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ITransferProbe { function sample() external view returns (uint256); }
interface ITransferToken { function transfer(address to, uint256 amount) external returns (bool); }

contract TransferDelta {
    ITransferProbe public probe;
    ITransferToken public token;
    uint256 public checkpoint = 1e18;
    mapping(address => uint256) public units;

    function settle(address user) external {
        uint256 oldValue = checkpoint;
        uint256 observed = probe.sample();
        checkpoint = observed > checkpoint ? observed : checkpoint;
        uint256 amount = (checkpoint - oldValue) * units[user] / 1e18;
        token.transfer(user, amount);
    }
}
