pragma solidity ^0.8.20;

interface IVaultState {
    function state(address owner) external view returns (uint256, uint256, uint256, uint256);
}

contract ExternalReturnAccounting {
    IVaultState stateSource;

    function collateralOf(address owner) internal view returns (uint256 collateral) {
        (, collateral, , uint256 epoch) = stateSource.state(owner);
        epoch;
    }

    function _nav(address owner) internal view returns (uint256) {
        return collateralOf(owner);
    }
}

