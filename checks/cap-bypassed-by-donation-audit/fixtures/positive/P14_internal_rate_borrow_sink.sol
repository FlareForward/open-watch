// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract InternalRateBorrow {
    IERC20 public underlying; IERC20 public borrowToken; uint256 public totalSupply; uint256 public supplyCap = 1e24;
    mapping(address => uint256) public balanceOf; mapping(address => uint256) public debt;
    function _cash() internal view returns (uint256) { return underlying.balanceOf(address(this)); }
    function _rate() internal view returns (uint256) { return totalSupply == 0 ? 1e18 : _cash() * 1e18 / totalSupply; }
    function mint(uint256 amount) external {
        require(_cash() + amount <= supplyCap, "cap");
        uint256 shares = amount * 1e18 / _rate();
        underlying.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += shares; totalSupply += shares;
    }
    function borrow(uint256 amt) external {
        require(debt[msg.sender] + amt <= balanceOf[msg.sender] * _rate() / 1e18 * 8 / 10, "undercollateralized");
        debt[msg.sender] += amt; borrowToken.transfer(msg.sender, amt);
    }
}
