// SPDX-License-Identifier: MIT
// Layer: ANALYSIS hard negative. borrow() performs an in-function spot read for display,
// but the lending value is derived only from fresh Chainlink data.
pragma solidity ^0.8.24;

interface IAggregatorV3Feed {
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

interface IIntrafnDisplayPair {
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
}

interface IIntrafnDebtAsset {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract FeedIntrafnNegativeLender {
    IAggregatorV3Feed public feed;
    IIntrafnDisplayPair public displayPair;
    IIntrafnDebtAsset public debtAsset;
    mapping(address => uint256) public collateralBalance;
    mapping(address => uint256) public debt;

    event BorrowDisplayReserves(address indexed account, uint112 reserve0, uint112 reserve1);

    constructor(
        IAggregatorV3Feed feed_,
        IIntrafnDisplayPair displayPair_,
        IIntrafnDebtAsset debtAsset_
    ) {
        feed = feed_;
        displayPair = displayPair_;
        debtAsset = debtAsset_;
    }

    function freshFeedPrice() public view returns (uint256) {
        (, int256 answer,, uint256 updatedAt,) = feed.latestRoundData();
        require(updatedAt + 1 hours >= block.timestamp, "stale");
        require(answer > 0, "bad");
        return uint256(answer);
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
