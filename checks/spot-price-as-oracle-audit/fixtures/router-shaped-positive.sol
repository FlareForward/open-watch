// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IRouterShapedPositivePair {
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
}

interface IRouterShapedPositiveToken {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract RouterShapedReserveBackedLender {
    IRouterShapedPositivePair public pair;
    IRouterShapedPositiveToken public debtAsset;
    mapping(address => uint256) public collateralBalance;
    mapping(address => uint256) public debt;

    constructor(IRouterShapedPositivePair pair_, IRouterShapedPositiveToken debtAsset_) {
        pair = pair_;
        debtAsset = debtAsset_;
    }

    function deposit(uint256 amount) external {
        collateralBalance[msg.sender] += amount;
    }

    function borrow(uint256 amount) external {
        (uint112 reserve0, uint112 reserve1,) = pair.getReserves();
        uint256 collateralValue = collateralBalance[msg.sender] * uint256(reserve1) / uint256(reserve0);
        uint256 borrowLimit = collateralValue / 2;
        require(debt[msg.sender] + amount <= borrowLimit, "limit");
        debt[msg.sender] += amount;
        debtAsset.transfer(msg.sender, amount);
    }

    function _addLiquidity(
        address tokenA,
        address tokenB,
        uint256 amountADesired,
        uint256 amountBDesired
    ) internal pure returns (uint256 amountA, uint256 amountB) {
        tokenA;
        tokenB;
        return (amountADesired, amountBDesired);
    }

    function quote(uint256 amountA, uint256 reserveA, uint256 reserveB) public pure returns (uint256 amountB) {
        reserveA;
        reserveB;
        return amountA;
    }

    function getAmountOut(uint256 amountIn, uint256 reserveIn, uint256 reserveOut) public pure returns (uint256 amountOut) {
        reserveIn;
        reserveOut;
        return amountIn;
    }

    function getAmountsOut(uint256 amountIn, address[] memory path) public pure returns (uint256[] memory amounts) {
        path;
        amounts = new uint256[](1);
        amounts[0] = amountIn;
    }

    function swapExactETHForTokens(
        uint256 amountOutMin,
        address[] calldata path,
        address to,
        uint256 deadline
    ) external payable returns (uint256[] memory amounts) {
        amountOutMin;
        path;
        to;
        deadline;
        amounts = new uint256[](1);
        amounts[0] = msg.value;
    }
}
