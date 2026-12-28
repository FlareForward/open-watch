// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IDeployerPair { function sync() external; }

contract DeployerOnly {
    mapping(address => uint256) public balances;
    address public immutable deployer;
    address public immutable market;
    address public immutable treasury;

    constructor(address market_, address treasury_) {
        deployer = msg.sender;
        market = market_;
        treasury = treasury_;
    }

    function controlledMove(uint256 amount) external {
        require(msg.sender == deployer, "deployer only");
        balances[market] -= amount;
        balances[treasury] += amount;
        IDeployerPair(market).sync();
    }
}
