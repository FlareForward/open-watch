pragma solidity ^0.8.20;

contract FunctionNameAccounting {
    function assetBalance(bytes memory response) internal pure returns (uint256 amount) {
        (, amount, ) = abi.decode(response, (uint256, uint256, uint256));
    }

    function solvency(bytes memory response) external pure returns (uint256) {
        return assetBalance(response);
    }
}

