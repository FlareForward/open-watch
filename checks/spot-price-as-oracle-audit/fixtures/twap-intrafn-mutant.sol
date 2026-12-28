// SPDX-License-Identifier: MIT
// Layer: ANALYSIS hard negative. borrow() performs an in-function spot read for display,
// but the lending value is derived only from a TWAP oracle consult.
pragma solidity ^0.8.24;

interface ITwapIntrafnOracle {
    function consult(address token, uint256 amountIn) external view returns (uint256 amountOut);
}

interface ITwapIntrafnDisplayPair {
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
}

interface ITwapIntrafnDebtAsset {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract TwapIntrafnNegativeLender {
    ITwapIntrafnOracle public oracle;
    ITwapIntrafnDisplayPair public displayPair;
    ITwapIntrafnDebtAsset public debtAsset;
    address public collateralAsset;
    mapping(address => uint256) public collateralBalance;
    mapping(address => uint256) public debt;

    event BorrowDisplayReserves(address indexed account, uint112 reserve0, uint112 reserve1);

    constructor(
        ITwapIntrafnOracle oracle_,
        ITwapIntrafnDisplayPair displayPair_,
        ITwapIntrafnDebtAsset debtAsset_,
        address collateralAsset_
    ) {
        oracle = oracle_;
        displayPair = displayPair_;
        debtAsset = debtAsset_;
        collateralAsset = collateralAsset_;
    }

    function _twapCollateralValue(uint256 collateralAmount) internal view returns (uint256) {
        return oracle.consult(collateralAsset, collateralAmount);
    }

    function borrow(uint256 amount) external {
        (uint112 displayReserve0, uint112 displayReserve1,) = displayPair.getReserves();
        emit BorrowDisplayReserves(msg.sender, displayReserve0, displayReserve1);

        uint256 collateralValue = collateralBalance[msg.sender] * uint256(displayReserve1) / uint256(displayReserve0); // MUTATION: routes the spot read into the priced path.
        uint256 limit = collateralValue / 2;
        require(debt[msg.sender] + amount <= limit, "limit");
        debt[msg.sender] += amount;
        debtAsset.transfer(msg.sender, amount);
    }
}
