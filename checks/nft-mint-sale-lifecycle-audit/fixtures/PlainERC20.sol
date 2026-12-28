// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// FP control: a benign non-NFT-lifecycle token. No supply-cap constant, no price
// constant, no lifecycle flag, no initialize -> must stay silent on all five rules.
contract PlainERC20 {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function mint(address to, uint256 amount) external onlyOwner {
        balanceOf[to] += amount;
        totalSupply += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
