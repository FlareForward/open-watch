// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PlainERC20 {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function mint(uint256 amount) external {
        _mint(msg.sender, amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function _mint(address account, uint256 amount) internal {
        balanceOf[account] += amount;
        totalSupply += amount;
    }
}
