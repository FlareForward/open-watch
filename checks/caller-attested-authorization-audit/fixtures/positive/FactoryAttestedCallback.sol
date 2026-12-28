// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IPool {
    function factory() external view returns (address);
}

contract FactoryAttestedCallback {
    error UnknownPool();

    address public immutable canonicalFactory;

    constructor(address factory_) {
        canonicalFactory = factory_;
    }

    function uniswapV3SwapCallback(int256 amount0Delta, int256 amount1Delta, bytes calldata data) external {
        if (IPool(msg.sender).factory() != canonicalFactory) revert UnknownPool();

        amount0Delta;
        amount1Delta;
        data;
    }
}
