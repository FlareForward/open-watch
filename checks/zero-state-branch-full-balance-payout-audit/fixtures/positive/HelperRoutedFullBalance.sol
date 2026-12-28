// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IHelperAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract HelperRoutedFullBalance {
    IHelperAsset public immutable asset;
    uint256 public capacity;

    constructor(IHelperAsset asset_) { asset = asset_; }

    function claim(uint256 portion, address recipient) external {
        _claim(portion, recipient);
    }

    function _claim(uint256 portion, address recipient) internal {
        if (capacity == 0) {
            uint256 inventory = asset.balanceOf(address(this));
            _pay(recipient, inventory);
            return;
        }
        _pay(recipient, portion);
    }

    function _pay(address recipient, uint256 amount) internal {
        asset.transfer(recipient, amount);
    }
}
