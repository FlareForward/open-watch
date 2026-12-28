pragma solidity ^0.8.24;

interface IAmbiguousVault {
    function balanceOf(address) external view returns (uint256);
    function convertToAssets(uint256) external view returns (uint256);
    function previewRedeem(uint256) external view returns (uint256);
}

contract AmbiguousAccounting {
    IAmbiguousVault internal shareSource;
    IAmbiguousVault internal converter;

    function realAssets() external view returns (uint256) {
        uint256 shares = shareSource.balanceOf(address(this));
        return converter.convertToAssets(shares);
    }
}
