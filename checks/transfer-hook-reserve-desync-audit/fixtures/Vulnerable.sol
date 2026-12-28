// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IPair {
    function sync() external;
}
contract TransferHookReserveDesyncVulnerable {
    address public immutable pancakePair;
    address public constant DEAD = 0x000000000000000000000000000000000000dEaD;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public totalSupply;

    constructor(address pair_) {
        pancakePair = pair_;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        if (amount != 0) {
            uint256 allowed = allowance[from][msg.sender];
            require(allowed >= amount, "allowance");
            allowance[from][msg.sender] = allowed - amount;
        }
        _update(from, to, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _update(msg.sender, to, amount);
        return true;
    }

    function _update(address from, address to, uint256 amount) internal {
        if (amount != 0) {
            balanceOf[from] -= amount;
            balanceOf[to] += amount;
        }
        if (from == pancakePair && to == DEAD) {
            _harvest();
        }
    }

    function _harvest() internal {
        mintReward(pancakePair, 500 ether);
    }

    function mintReward(address to, uint256 amount) internal {
        totalSupply += amount;
        balanceOf[to] += amount;
    }
}
