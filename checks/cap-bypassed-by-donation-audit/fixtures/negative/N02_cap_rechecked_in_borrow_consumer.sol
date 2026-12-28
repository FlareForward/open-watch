// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract BorrowRecheck {
    IERC20 public underlying; IERC20 public debtToken; uint256 public totalSupply; uint256 public supplyCap = 1e24;
    mapping(address => uint256) public balanceOf; mapping(address => uint256) public debt;
    function totalAssets() public view returns (uint256) { return underlying.balanceOf(address(this)); }
    function exchangeRate() public view returns (uint256) { return totalSupply == 0 ? 1e18 : totalAssets() * 1e18 / totalSupply; }
    function mint(uint256 amount) external {
        require(totalAssets() + amount <= supplyCap, "cap");
        uint256 shares = amount * 1e18 / exchangeRate();
        underlying.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += shares; totalSupply += shares;
    }
    function borrow(uint256 amt) external {
        require(totalAssets() <= supplyCap, "market over cap: borrowing disabled");
        require(debt[msg.sender] + amt <= balanceOf[msg.sender] * exchangeRate() / 1e18 * 8 / 10, "ltv");
        debt[msg.sender] += amt; debtToken.transfer(msg.sender, amt);
    }
}
