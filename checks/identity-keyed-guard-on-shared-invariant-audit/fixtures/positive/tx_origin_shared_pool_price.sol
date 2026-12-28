// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IPoolManagerLike {
    function getSlot0(bytes32 poolId) external view returns (uint160 sqrtPriceX96, int24 tick, uint24 fee, uint24 protocolFee);
}

contract TxOriginSharedPoolPrice {
    IPoolManagerLike public poolManager;
    bytes32 public poolId;
    mapping(address => uint64) public lastSwapBlockOf;

    error SwapInSameBlock();

    modifier noSameBlockSwap() {
        if (uint64(block.number) <= lastSwapBlockOf[tx.origin]) revert SwapInSameBlock();
        _;
        lastSwapBlockOf[tx.origin] = uint64(block.number);
    }

    function borrow(uint256 collateralAmount) external noSameBlockSwap returns (uint256 plannedDebt) {
        (uint160 sqrtP,,,) = poolManager.getSlot0(poolId);
        uint256 collateralValue = uint256(sqrtP) * collateralAmount;
        plannedDebt = (collateralValue * 7000) / 10_000;
    }
}
