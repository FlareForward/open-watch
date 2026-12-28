pragma solidity ^0.8.20;

contract TailSkipAccounting {
    function collateralBalance(bytes memory response) internal pure returns (uint256 collateral) {
        (collateral, , ) = abi.decode(response, (uint256, uint256, uint256));
    }

    function collateralValue(bytes memory response) external pure returns (uint256) {
        return collateralBalance(response);
    }
}

