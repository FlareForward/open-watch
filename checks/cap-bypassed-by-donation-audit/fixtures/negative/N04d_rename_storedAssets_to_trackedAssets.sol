// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface IERC20 { function balanceOf(address) external view returns (uint256); function transferFrom(address,address,uint256) external returns (bool); function transfer(address,uint256) external returns (bool); }

contract DeltaVault {
    IERC20 public immutable asset; uint256 public totalSupply; uint256 public trackedAssets; uint256 public depositCap = 5e24;
    mapping(address => uint256) public balanceOf;
    constructor(IERC20 a) { asset = a; }
    function _pull(uint256 a) internal returns (uint256) { uint256 b = asset.balanceOf(address(this)); asset.transferFrom(msg.sender, address(this), a); return asset.balanceOf(address(this)) - b; }
    function totalAssets() public view returns (uint256) { return trackedAssets; }
    function deposit(uint256 assets, address r) external returns (uint256 shares) {
        require(trackedAssets + assets <= depositCap, "cap");
        uint256 got = _pull(assets);
        shares = totalSupply == 0 ? got : got * totalSupply / trackedAssets;
        trackedAssets += got; balanceOf[r] += shares; totalSupply += shares;
    }
    function convertToAssets(uint256 shares) external view returns (uint256) { return totalSupply == 0 ? shares : shares * trackedAssets / totalSupply; }
    function _push(address to, uint256 a) internal returns (uint256) { uint256 b = asset.balanceOf(address(this)); asset.transfer(to, a); return b - asset.balanceOf(address(this)); }
    function redeem(uint256 shares, address to) external returns (uint256) { uint256 assets = shares * trackedAssets / totalSupply; balanceOf[msg.sender] -= shares; totalSupply -= shares; trackedAssets -= _push(to, assets); return assets; }
}
