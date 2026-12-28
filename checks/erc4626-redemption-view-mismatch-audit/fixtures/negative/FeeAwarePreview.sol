pragma solidity ^0.8.24;

interface IERC4626FeeAware {
    function balanceOf(address) external view returns (uint256);
    function convertToAssets(uint256) external view returns (uint256);
    function previewRedeem(uint256) external view returns (uint256);
}

contract FeeAwareAccounting {
    IERC4626FeeAware internal vault;

    function realAssets() external view returns (uint256 assets) {
        uint256 shares = vault.balanceOf(address(this));
        return vault.previewRedeem(shares);
    }
}
