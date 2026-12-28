// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IPositionManagerLike {
    function modifyLiquiditiesWithoutUnlock(bytes calldata actions, bytes[] calldata params, uint256 deadline)
        external
        payable;
}

contract CloseCurrencyInAfterSwap {
    IPositionManagerLike public immutable positionManager;

    constructor(IPositionManagerLike manager) {
        positionManager = manager;
    }

    function afterSwap(address, bytes calldata) external returns (bytes4) {
        settleOpenCurrency();
        return this.afterSwap.selector;
    }

    function settleOpenCurrency() internal {
        bytes memory actions = abi.encode("CLOSE_CURRENCY");
        bytes[] memory params = new bytes[](1);
        positionManager.modifyLiquiditiesWithoutUnlock(actions, params, block.timestamp);
    }
}
