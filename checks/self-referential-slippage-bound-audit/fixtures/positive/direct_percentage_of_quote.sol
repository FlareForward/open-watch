// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IPositionManagerDirect {
    struct MintParams {
        uint256 amount0Desired;
        uint256 amount1Desired;
        uint256 amount0Min;
        uint256 amount1Min;
        address recipient;
        uint256 deadline;
    }

    function mint(MintParams calldata params) external;
}

contract DirectPercentageOfQuote {
    IPositionManagerDirect public manager;

    function deposit(uint256 usdtIn) external {
        uint256 requiredBTX = _calculateQuote(usdtIn);
        uint256 amount1Min = requiredBTX * 97 / 100;

        manager.mint(
            IPositionManagerDirect.MintParams({
                amount0Desired: usdtIn,
                amount1Desired: requiredBTX,
                amount0Min: usdtIn * 99 / 100,
                amount1Min: amount1Min,
                recipient: msg.sender,
                deadline: block.timestamp
            })
        );
    }

    function _calculateQuote(uint256 usdtIn) internal view returns (uint256) {
        return usdtIn * 2;
    }
}
