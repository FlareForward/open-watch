// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IPairAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract PairBurnStyle {
    IPairAsset public immutable token0;
    IPairAsset public immutable token1;
    uint112 public reserve0;
    uint112 public reserve1;

    constructor(IPairAsset token0_, IPairAsset token1_) {
        token0 = token0_;
        token1 = token1_;
    }

    function burn(address recipient) external {
        uint256 amount0 = token0.balanceOf(address(this)) - reserve0;
        uint256 amount1 = token1.balanceOf(address(this)) - reserve1;
        token0.transfer(recipient, amount0);
        token1.transfer(recipient, amount1);
    }
}
