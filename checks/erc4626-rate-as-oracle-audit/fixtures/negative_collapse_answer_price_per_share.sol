// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface ICollapseRateVault {
    function pricePerShare() external view returns (uint256);
}

contract CollapseIdentifierNoSink {
    ICollapseRateVault public immutable vault;
    uint256 public collateralValueHint;

    constructor(ICollapseRateVault vault_) {
        vault = vault_;
    }

    function getUnderlyingPrice(address) external view returns (uint256) {
        uint256 answerPricePerShare = vault.pricePerShare();
        answerPricePerShare = collateralValueHint + 1;
        return answerPricePerShare;
    }
}
