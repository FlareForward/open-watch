// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IPositionManagerLike {
    function modifyLiquiditiesWithoutUnlock(bytes calldata actions, bytes[] calldata params, uint256 deadline)
        external
        payable;
}

interface IPoolManagerLike {
    function unlock(bytes calldata data) external returns (bytes memory);
}

contract KeeperRebalanceOwnUnlock {
    address public keeper;
    IPositionManagerLike public immutable positionManager;
    IPoolManagerLike public immutable poolManager;

    modifier onlyKeeper() {
        require(msg.sender == keeper, "keeper");
        _;
    }

    constructor(IPositionManagerLike manager, IPoolManagerLike pool) {
        keeper = msg.sender;
        positionManager = manager;
        poolManager = pool;
    }

    function beforeSwap(address, bytes calldata) external returns (bytes4) {
        return this.beforeSwap.selector;
    }

    function triggerKeeperRebalance() external onlyKeeper {
        poolManager.unlock(abi.encode("fresh keeper unlock"));
    }

    function unlockCallback(bytes calldata) external onlyKeeper returns (bytes memory) {
        reBalance();
        return "";
    }

    function reBalance() internal onlyKeeper {
        bytes memory actions = abi.encodePacked("BURN_POSITION", "TAKE_PAIR");
        bytes[] memory params = new bytes[](2);
        positionManager.modifyLiquiditiesWithoutUnlock(actions, params, block.timestamp);
    }
}
