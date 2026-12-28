pragma solidity ^0.8.24;

interface IERC4626 {
    function balanceOf(address) external view returns (uint256);
    function convertToAssets(uint256) external view returns (uint256);
    function previewRedeem(uint256) external view returns (uint256);
}

contract AccountingLens {
    struct Config {
        IERC4626 underlying;
    }

    Config internal config;

    function portfolioValue() external view returns (uint256) {
        IERC4626 selected = config.underlying;
        uint256 held = selected.balanceOf(address(this));
        return held == 0
            ? 0
            : selected.convertToAssets(held);
    }
}
