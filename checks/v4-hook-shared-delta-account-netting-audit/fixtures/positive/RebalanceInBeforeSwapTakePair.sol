// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IPositionManagerLike {
    function modifyLiquiditiesWithoutUnlock(bytes calldata actions, bytes[] calldata params, uint256 deadline)
        external
        payable;
}

contract RebalanceInBeforeSwapTakePair {
    IPositionManagerLike public immutable positionManager;

    constructor(IPositionManagerLike manager) {
        positionManager = manager;
    }

    function beforeSwap(address, bytes calldata) external returns (bytes4) {
        if (block.timestamp > 1) {
            reBalance();
        }
        return this.beforeSwap.selector;
    }

    function reBalance() internal {
        bytes memory actions = abi.encodePacked("BURN_POSITION", "TAKE_PAIR");
        bytes[] memory params = new bytes[](2);
        positionManager.modifyLiquiditiesWithoutUnlock(actions, params, block.timestamp);
    }
}
