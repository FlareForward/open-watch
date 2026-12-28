// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20NegativeCash {
    function transfer(address, uint256) external returns (bool);
    function transferFrom(address, address, uint256) external returns (bool);
}

contract InternalTotalCashMarket {
    IERC20NegativeCash public immutable underlying;
    uint256 public totalSupply;
    uint256 public totalCash;
    uint256 public totalBorrows;
    uint256 public totalReserves;
    uint256 public supplyCap = 20_000_000e18;
    mapping(address => uint256) public balanceOf;

    constructor(IERC20NegativeCash underlying_) {
        underlying = underlying_;
    }

    function exchangeRate() public view returns (uint256) {
        if (totalSupply == 0) return 1e18;
        return (totalCash + totalBorrows - totalReserves) * 1e18 / totalSupply;
    }

    function mint(uint256 amount) external {
        require(totalCash + totalBorrows - totalReserves + amount <= supplyCap, "cap");
        uint256 shares = amount * 1e18 / exchangeRate();
        underlying.transferFrom(msg.sender, address(this), amount);
        totalCash += amount;
        balanceOf[msg.sender] += shares;
        totalSupply += shares;
    }

    function redeem(uint256 shares) external {
        uint256 assets = shares * exchangeRate() / 1e18;
        balanceOf[msg.sender] -= shares;
        totalSupply -= shares;
        totalCash -= assets;
        underlying.transfer(msg.sender, assets);
    }

    function collateralValue(address account, uint256 price) external view returns (uint256) {
        return balanceOf[account] * exchangeRate() / 1e18 * price / 1e18;
    }
}

