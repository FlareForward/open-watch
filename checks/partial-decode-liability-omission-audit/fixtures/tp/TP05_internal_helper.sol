pragma solidity ^0.8.20;

contract HelperAccounting {
    function readAssets(bytes memory response) internal pure returns (uint256 assets) {
        (assets, , uint256 status) = abi.decode(response, (uint256, uint256, uint256));
        status;
    }

    function normalize(bytes memory response) internal pure returns (uint256) {
        return readAssets(response);
    }

    function addBacking(bytes memory response) internal pure returns (uint256) {
        return normalize(response);
    }

    function distributableSurplus(bytes memory response) external pure returns (uint256) {
        return addBacking(response);
    }
}

