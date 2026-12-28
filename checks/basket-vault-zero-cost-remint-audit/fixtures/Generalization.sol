// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IUnit {
    function balanceOf(address account) external view returns (uint256);
    function safeTransferFrom(address from, address to, uint256 amount) external;
}

contract MeridianSet {
    IUnit[] public components;
    mapping(address => uint256) public unitsOf;
    uint256 public supply;

    function join(uint256 amount) external {
        for (uint256 cursor = 0; cursor < components.length; ++cursor) {
            IUnit unit = components[cursor];
            uint256 reserve = unit.balanceOf(address(this));
            uint256 due = reserve * amount / supply;
            unit.safeTransferFrom(msg.sender, address(this), due);
        }

        _issue(msg.sender, amount);
    }

    function _issue(address account, uint256 amount) internal {
        unitsOf[account] += amount;
        supply += amount;
    }
}
