// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IReservePool {
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 updatedAt);
}

contract GlobalGuardSharedInvariant {
    IReservePool public pool;
    uint256 public lastActionBlock;

    error SameBlock();

    modifier oncePerBlockGlobally() {
        if (block.number <= lastActionBlock) revert SameBlock();
        _;
        lastActionBlock = block.number;
    }

    function borrow(uint256 amount) external oncePerBlockGlobally returns (uint256 quoted) {
        (uint112 reserve0, uint112 reserve1,) = pool.getReserves();
        quoted = (amount * uint256(reserve1)) / uint256(reserve0);
    }
}
