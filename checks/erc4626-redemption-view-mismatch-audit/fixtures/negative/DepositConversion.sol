pragma solidity ^0.8.24;

interface IDepositMath {
    function convertToAssets(uint256) external view returns (uint256);
    function previewRedeem(uint256) external view returns (uint256);
}

contract DepositLimitLens {
    IDepositMath internal vault;

    function assetLimit(uint256 shareLimit) external view returns (uint256) {
        return vault.convertToAssets(shareLimit);
    }
}
