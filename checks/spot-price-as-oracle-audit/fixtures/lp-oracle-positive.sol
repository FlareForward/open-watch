// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface ILPPair {
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
    function totalSupply() external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
}

interface IStable {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract LPTokenLender {
    ILPPair public pair;
    IStable public stable;
    mapping(address => uint256) public debt;

    constructor(ILPPair pair_, IStable stable_) {
        pair = pair_;
        stable = stable_;
    }

    function borrowAgainstLP(uint256 amount) external {
        (uint112 reserve0, uint112 reserve1,) = pair.getReserves();
        uint256 lpUnits = pair.balanceOf(msg.sender);
        uint256 poolSupply = pair.totalSupply();
        uint256 underlyingValue = lpUnits * (uint256(reserve0) + uint256(reserve1)) / poolSupply;
        uint256 line = underlyingValue / 2;
        require(debt[msg.sender] + amount <= line, "line");
        debt[msg.sender] += amount;
        stable.transfer(msg.sender, amount);
    }
}
