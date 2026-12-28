// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20NegativeRecheck {
    function balanceOf(address) external view returns (uint256);
    function transferFrom(address, address, uint256) external returns (bool);
}

contract CollateralPathRechecksCap {
    IERC20NegativeRecheck public immutable underlying;
    uint256 public totalSupply;
    uint256 public totalBorrows;
    uint256 public totalReserves;
    uint256 public supplyCap = 20_000_000e18;
    mapping(address => uint256) public balanceOf;

    constructor(IERC20NegativeRecheck underlying_) {
        underlying = underlying_;
    }

    function managedAssets() public view returns (uint256) {
        return underlying.balanceOf(address(this)) + totalBorrows - totalReserves;
    }

    function exchangeRate() public view returns (uint256) {
        return totalSupply == 0 ? 1e18 : managedAssets() * 1e18 / totalSupply;
    }

    function mint(uint256 amount) external {
        require(managedAssets() + amount <= supplyCap, "cap");
        uint256 shares = amount * 1e18 / exchangeRate();
        underlying.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += shares;
        totalSupply += shares;
    }

    function collateralValue(address account, uint256 price) external view returns (uint256) {
        require(managedAssets() <= supplyCap, "cap exceeded");
        return balanceOf[account] * exchangeRate() / 1e18 * price / 1e18;
    }
}

