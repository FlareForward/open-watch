// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract CappedMintBase {
    IERC20 public underlying; uint256 public totalSupply; uint256 public supplyCap = 1e24;
    mapping(address => uint256) public balanceOf;
    function getCash() public view returns (uint256) { return underlying.balanceOf(address(this)); }
    function exchangeRate() public view virtual returns (uint256);
    function mint(uint256 amount) external {
        require(getCash() + amount <= supplyCap, "cap");
        uint256 shares = amount * 1e18 / exchangeRate();
        underlying.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += shares; totalSupply += shares;
    }
}
contract Market is CappedMintBase {
    function exchangeRate() public view override returns (uint256) { return totalSupply == 0 ? 1e18 : getCash() * 1e18 / totalSupply; }
    function collateralValue(address a, uint256 p) external view returns (uint256) { return balanceOf[a] * exchangeRate() / 1e18 * p / 1e18; }
}
