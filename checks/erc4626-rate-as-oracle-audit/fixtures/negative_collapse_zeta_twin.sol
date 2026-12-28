// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ICollapseRateVaultTwin {
    function pricePerShare() external view returns (uint256);
}

contract CollapseIdentifierTwinNoSink {
    ICollapseRateVaultTwin public immutable vault;
    uint256 public collateralValueHint;

    constructor(ICollapseRateVaultTwin vault_) {
        vault = vault_;
    }

    function getUnderlyingPrice(address) external view returns (uint256) {
        uint256 zetaUnits = vault.pricePerShare();
        zetaUnits = collateralValueHint + 1;
        return zetaUnits;
    }
}
