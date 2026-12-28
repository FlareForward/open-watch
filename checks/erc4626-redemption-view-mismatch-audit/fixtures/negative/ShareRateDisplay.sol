pragma solidity ^0.8.24;

interface IRateSource {
    function convertToAssets(uint256) external view returns (uint256);
    function previewRedeem(uint256) external view returns (uint256);
}

contract DisplayLens {
    IRateSource internal source;

    // A UI rate for one share is not a claim about realizable held assets.
    function shareRate() external view returns (uint256) {
        return source.convertToAssets(1_000_000_000_000_000_000);
    }
}
