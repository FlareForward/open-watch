// SPDX-License-Identifier: MIT
// Layer: ANALYSIS. The getReserves read keeps this file inside the structural scan;
// the lending value is derived only from latestRoundData.
pragma solidity ^0.8.24;

interface IChainlinkFeed {
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

interface IDisplayPair {
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract ChainlinkScannedNegativeLender {
    IChainlinkFeed public feed;
    IDisplayPair public displayPair;
    IERC20 public debtAsset;
    mapping(address => uint256) public collateralBalance;
    mapping(address => uint256) public debt;

    constructor(IChainlinkFeed feed_, IDisplayPair displayPair_, IERC20 debtAsset_) {
        feed = feed_;
        displayPair = displayPair_;
        debtAsset = debtAsset_;
    }

    function poolReservesForDisplay() external view returns (uint112 reserve0, uint112 reserve1) {
        (reserve0, reserve1,) = displayPair.getReserves();
    }

    function borrow(uint256 amount) external {
        (, int256 answer,, uint256 updatedAt,) = feed.latestRoundData();
        require(updatedAt + 1 hours >= block.timestamp, "stale");
        require(answer > 0, "bad");
        uint256 value = collateralBalance[msg.sender] * uint256(answer) / 1e8;
        uint256 limit = value / 2;
        require(debt[msg.sender] + amount <= limit, "limit");
        debt[msg.sender] += amount;
        debtAsset.transfer(msg.sender, amount);
    }
}
