// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IBurnPair { function burn(address recipient) external returns (uint256, uint256); }

contract RouterRemoveLiquidity {
    IBurnPair public immutable pair;

    constructor(IBurnPair pair_) { pair = pair_; }

    function removeLiquidity(address recipient) external returns (uint256 amount0, uint256 amount1) {
        return pair.burn(recipient);
    }
}
