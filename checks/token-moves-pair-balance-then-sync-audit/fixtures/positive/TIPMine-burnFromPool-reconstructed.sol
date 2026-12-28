// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// RECONSTRUCTION: minimal quoted TIP/TIPMine burnFromPool -> sync mechanism.
interface IPair { function sync() external; }

contract Tip {
    mapping(address => uint256) public balanceOf;
    address public pool;
    address public miningContract;

    modifier onlyMining() {
        require(msg.sender == miningContract);
        _;
    }

    function burnFromPool(uint256 amount) external onlyMining {
        balanceOf[pool] -= amount;
        balanceOf[address(0xdead)] += amount;
        IPair(pool).sync();
    }
}

contract Mine {
    Tip public tip;
    uint256 public lastMineTime;
    uint256 public totalMined;
    uint256 public initialTotalSupply = 1e27;

    function mine() external {
        require(block.timestamp >= lastMineTime + 1 days);
        lastMineTime = block.timestamp;
        tip.burnFromPool((initialTotalSupply - totalMined) * 200 / 10000);
    }
}
