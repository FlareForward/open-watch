// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract SkimMarket {
    IERC20 public underlying; uint256 public totalSupply; uint256 public totalManaged; uint256 public reserves; uint256 public supplyCap = 1e24;
    mapping(address => uint256) public balanceOf;
    function _skim() internal { uint256 bal = underlying.balanceOf(address(this)); if (bal > totalManaged + reserves) reserves = bal - totalManaged; }
    function _accrue() internal { _skim(); }
    function exchangeRateCurrent() public returns (uint256) { _accrue(); return totalSupply == 0 ? 1e18 : totalManaged * 1e18 / totalSupply; }
    function mint(uint256 amount) external {
        _accrue();
        require(totalManaged + amount <= supplyCap, "cap");
        uint256 shares = amount * 1e18 / exchangeRateCurrent();
        underlying.transferFrom(msg.sender, address(this), amount);
        totalManaged += amount; balanceOf[msg.sender] += shares; totalSupply += shares;
    }
}
