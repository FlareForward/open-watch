// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20PositiveMoonwell {
    function balanceOf(address) external view returns (uint256);
    function transferFrom(address, address, uint256) external returns (bool);
}

// Lending-market-shaped fixture. supplyCap is enforced only on the mint path.
// Anyone can transfer underlying directly to this contract, raising the exchange rate with no shares minted.
contract CTokenCapOnMint {
    IERC20PositiveMoonwell public underlying;
    uint256 public totalSupply;
    uint256 public totalBorrows;
    uint256 public totalReserves;
    uint256 public supplyCap = 20_000_000e18;
    mapping(address => uint256) public balanceOf;

    function exchangeRate() public view returns (uint256) {
        if (totalSupply == 0) return 1e18;
        return (underlying.balanceOf(address(this)) + totalBorrows - totalReserves) * 1e18 / totalSupply;
    }

    function mint(uint256 amount) external {
        require(underlying.balanceOf(address(this)) + totalBorrows - totalReserves + amount <= supplyCap, "cap");
        uint256 shares = amount * 1e18 / exchangeRate();
        underlying.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += shares;
        totalSupply += shares;
    }

    function collateralValue(address account, uint256 price) external view returns (uint256) {
        return balanceOf[account] * exchangeRate() / 1e18 * price / 1e18;
    }
}
