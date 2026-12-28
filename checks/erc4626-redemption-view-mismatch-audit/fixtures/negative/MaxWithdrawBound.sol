pragma solidity ^0.8.24;

interface IBoundedVault {
    function balanceOf(address) external view returns (uint256);
    function convertToAssets(uint256) external view returns (uint256);
    function maxWithdraw(address) external view returns (uint256);
    function previewRedeem(uint256) external view returns (uint256);
}

contract BoundedAccounting {
    IBoundedVault internal vault;

    function totalAssets() external view returns (uint256) {
        uint256 gross = vault.convertToAssets(vault.balanceOf(address(this)));
        uint256 cap = vault.maxWithdraw(address(this));
        return gross < cap ? gross : cap;
    }
}
