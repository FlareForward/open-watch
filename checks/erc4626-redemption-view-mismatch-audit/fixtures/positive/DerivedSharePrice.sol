pragma solidity ^0.8.24;

interface ITokenizedPosition {
    function balanceOf(address) external view returns (uint256);
    function convertToShares(uint256) external view returns (uint256);
    function convertToAssets(uint256) external view returns (uint256);
    function previewRedeem(uint256) external view returns (uint256);
}

contract RateDerivedValue {
    ITokenizedPosition internal position;

    function netAssetValue() external view returns (uint256) {
        uint256 held = position.balanceOf(address(this));
        uint256 scale = 1_000_000;
        return held * scale / position.convertToShares(scale);
    }
}
