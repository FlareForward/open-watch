// SPDX-License-Identifier: MIT
// Layer: PREFILTER. This fixture intentionally omits every pool spot-read token,
// so the source prefilter can skip it without reporting a finding.
pragma solidity ^0.8.20;

interface AggregatorV3Interface {
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract ChainlinkBackedLender {
    AggregatorV3Interface public feed;
    IERC20 public debtAsset;
    mapping(address => uint256) public collateralBalance;
    mapping(address => uint256) public debt;

    constructor(AggregatorV3Interface feed_, IERC20 debtAsset_) {
        feed = feed_;
        debtAsset = debtAsset_;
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
