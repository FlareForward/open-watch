// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract ModHelper {
    IERC20 public immutable underlying; uint256 public totalSupply; uint256 public depositCap = 3e24;
    mapping(address => uint256) public shareBalance;
    constructor(IERC20 u) { underlying = u; }
    function cash() public view returns (uint256) { return underlying.balanceOf(address(this)); }
    function _enforceCap(uint256 a) internal view { require(cash() + a <= depositCap, "cap"); }
    modifier capped(uint256 a) { require(cash() + a <= depositCap, "cap"); _; }
    function exchangeRate() public view returns (uint256) { return totalSupply == 0 ? 1e18 : cash() * 1e18 / totalSupply; }
    function deposit(uint256 assets) external capped(assets) {
        uint256 shares = assets * 1e18 / exchangeRate();
        underlying.transferFrom(msg.sender, address(this), assets);
        shareBalance[msg.sender] += shares; totalSupply += shares;
    }
    function borrowCapacity(address a, uint256 cf) external view returns (uint256) { return shareBalance[a] * exchangeRate() / 1e18 * cf / 1e18; }
}
