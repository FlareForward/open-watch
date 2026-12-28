// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract TwoSinks {
    IERC20 public underlying; uint256 public totalSupply; uint256 public supplyCap = 1e24;
    mapping(address => uint256) public balanceOf;
    function cash() internal view returns (uint256) { return underlying.balanceOf(address(this)); }
    function _rate() internal view returns (uint256) { return totalSupply == 0 ? 1e18 : cash() * 1e18 / totalSupply; }
    function mint(uint256 amount) external {
        require(cash() + amount <= supplyCap, "cap");
        uint256 shares = amount * 1e18 / _rate();
        underlying.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += shares; totalSupply += shares;
    }
    function displayValue(address a) external view returns (uint256) {
        require(cash() <= supplyCap, "over cap");
        return balanceOf[a] * _rate() / 1e18;
    }
    function borrowCapacity(address a, uint256 cf) external view returns (uint256) { return balanceOf[a] * _rate() / 1e18 * cf / 1e18; }
}
