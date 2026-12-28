// SPDX-License-Identifier: MIT
// Layer: ANALYSIS. The getReserves read keeps this file inside the structural scan;
// the lending value is derived only from price0CumulativeLast TWAP state.
pragma solidity ^0.8.24;

interface ICumulativePair {
    function price0CumulativeLast() external view returns (uint256);
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract CumulativeTwapScannedNegativeLender {
    ICumulativePair public pair;
    IERC20 public debtAsset;
    uint256 public lastPrice0Cumulative;
    uint256 public lastObservationTimestamp;
    mapping(address => uint256) public collateralBalance;
    mapping(address => uint256) public debt;

    constructor(ICumulativePair pair_, IERC20 debtAsset_, uint256 lastPrice0Cumulative_, uint256 lastObservationTimestamp_) {
        pair = pair_;
        debtAsset = debtAsset_;
        lastPrice0Cumulative = lastPrice0Cumulative_;
        lastObservationTimestamp = lastObservationTimestamp_;
    }

    function poolReservesForDisplay() external view returns (uint112 reserve0, uint112 reserve1) {
        (reserve0, reserve1,) = pair.getReserves();
    }

    function borrow(uint256 amount) external {
        uint256 elapsed = block.timestamp - lastObservationTimestamp;
        require(elapsed >= 30 minutes, "window");
        uint256 cumulativeDelta = pair.price0CumulativeLast() - lastPrice0Cumulative;
        uint256 averagePriceX112 = cumulativeDelta / elapsed;
        uint256 twapValue = collateralBalance[msg.sender] * averagePriceX112 / (2 ** 112);
        uint256 limit = twapValue / 2;
        require(debt[msg.sender] + amount <= limit, "limit");
        debt[msg.sender] += amount;
        debtAsset.transfer(msg.sender, amount);
    }
}
