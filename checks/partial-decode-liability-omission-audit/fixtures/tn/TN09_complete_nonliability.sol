pragma solidity ^0.8.20;

contract CompleteAssetRecord {
    function totalAssets(bytes memory response) external pure returns (uint256) {
        (uint256 assets, uint256 reserve) = abi.decode(response, (uint256, uint256));
        return assets + reserve;
    }
}

