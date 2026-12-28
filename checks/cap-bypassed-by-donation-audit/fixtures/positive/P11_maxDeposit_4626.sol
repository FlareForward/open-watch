// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract MaxDepositVault {
    IERC20 public immutable asset; uint256 public totalSupply; uint256 public depositCap = 5e24;
    mapping(address => uint256) public balanceOf;
    constructor(IERC20 a) { asset = a; }
    function totalAssets() public view returns (uint256) { return asset.balanceOf(address(this)); }
    function maxDeposit(address) public view returns (uint256) {
        uint256 t = totalAssets();
        return t >= depositCap ? 0 : depositCap - t;
    }
    function deposit(uint256 assets, address r) external returns (uint256 shares) {
        require(assets <= maxDeposit(r), "ERC4626: deposit more than max");
        shares = totalSupply == 0 ? assets : assets * totalSupply / totalAssets();
        asset.transferFrom(msg.sender, address(this), assets);
        balanceOf[r] += shares; totalSupply += shares;
    }
    function convertToAssets(uint256 shares) external view returns (uint256) { return totalSupply == 0 ? shares : shares * totalAssets() / totalSupply; }
}
