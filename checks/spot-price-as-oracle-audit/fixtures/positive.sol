// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IPair {
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract ReserveBackedLender {
    IPair public pair;
    IERC20 public debtAsset;
    mapping(address => uint256) public collateralBalance;
    mapping(address => uint256) public debt;

    constructor(IPair pair_, IERC20 debtAsset_) {
        pair = pair_;
        debtAsset = debtAsset_;
    }

    function deposit(uint256 amount) external {
        collateralBalance[msg.sender] += amount;
    }

    function borrow(uint256 amount) external {
        (uint112 reserve0, uint112 reserve1,) = pair.getReserves();
        uint256 collateralValue = collateralBalance[msg.sender] * uint256(reserve1) / uint256(reserve0);
        uint256 borrowLimit = collateralValue / 2;
        require(debt[msg.sender] + amount <= borrowLimit, "limit");
        debt[msg.sender] += amount;
        debtAsset.transfer(msg.sender, amount);
    }
}
