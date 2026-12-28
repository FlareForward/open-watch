// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract OZStyleCappedVault {
    IERC20 public immutable _asset; uint256 public totalSupply; uint256 public depositCap = 5e24;
    mapping(address => uint256) public balanceOf;
    constructor(IERC20 a) { _asset = a; }
    function _decimalsOffset() internal pure returns (uint8) { return 6; }
    function totalAssets() public view returns (uint256) { return _asset.balanceOf(address(this)); }
    function deposit(uint256 assets, address r) external returns (uint256 shares) {
        require(totalAssets() + assets <= depositCap, "cap");
        shares = assets * (totalSupply + 10 ** _decimalsOffset()) / (totalAssets() + 1);
        _asset.transferFrom(msg.sender, address(this), assets);
        balanceOf[r] += shares; totalSupply += shares;
    }
    function convertToAssets(uint256 shares) external view returns (uint256) {
        return shares * (totalAssets() + 1) / (totalSupply + 10 ** _decimalsOffset());
    }
}
