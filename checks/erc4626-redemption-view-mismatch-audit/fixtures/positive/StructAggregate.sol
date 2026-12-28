pragma solidity ^0.8.24;

interface IFeeBearingContainer {
    function balanceOf(address) external view returns (uint256);
    function convertToAssets(uint256) external view returns (uint256);
    function previewRedeem(uint256) external view returns (uint256);
}

contract PortfolioAccounting {
    struct Sleeve {
        IFeeBearingContainer venue;
        bool enabled;
    }

    Sleeve[] internal sleeves;

    function totalAssets() external view returns (uint256 value) {
        for (uint256 i = 0; i < sleeves.length; i++) {
            Sleeve storage selected = sleeves[i];
            if (selected.enabled) {
                uint256 shares = selected.venue.balanceOf(address(this));
                value += selected.venue.convertToAssets(
                    shares
                );
            }
        }
    }
}
