// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20PositiveModifier {
    function balanceOf(address) external view returns (uint256);
    function transferFrom(address, address, uint256) external returns (bool);
}

contract ModifierDepositCap {
    IERC20PositiveModifier public immutable underlying;
    uint256 public totalSupply;
    uint256 public depositCap = 3_000_000e18;
    mapping(address => uint256) public shareBalance;

    constructor(IERC20PositiveModifier underlying_) {
        underlying = underlying_;
    }

    function cash() public view returns (uint256) {
        return underlying.balanceOf(address(this));
    }

    modifier withinDepositCap(uint256 assets) {
        require(cash() + assets <= depositCap, "deposit cap");
        _;
    }

    function exchangeRate() public view returns (uint256) {
        return totalSupply == 0 ? 1e18 : cash() * 1e18 / totalSupply;
    }

    function deposit(uint256 assets) external withinDepositCap(assets) {
        uint256 shares = assets * 1e18 / exchangeRate();
        underlying.transferFrom(msg.sender, address(this), assets);
        shareBalance[msg.sender] += shares;
        totalSupply += shares;
    }

    function borrowCapacity(address account, uint256 collateralFactor) external view returns (uint256) {
        return shareBalance[account] * exchangeRate() / 1e18 * collateralFactor / 1e18;
    }
}

