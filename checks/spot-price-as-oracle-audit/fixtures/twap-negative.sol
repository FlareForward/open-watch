// SPDX-License-Identifier: MIT
// Layer: PREFILTER. This fixture intentionally omits every pool spot-read token,
// so the source prefilter can skip it without reporting a finding.
pragma solidity ^0.8.20;

interface ITwapPool {
    function observe(uint32[] calldata secondsAgos) external view returns (int56[] memory tickCumulatives, uint160[] memory secondsPerLiquidity);
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract TwapBackedLender {
    ITwapPool public pool;
    IERC20 public debtAsset;
    mapping(address => uint256) public collateralBalance;
    mapping(address => uint256) public debt;

    constructor(ITwapPool pool_, IERC20 debtAsset_) {
        pool = pool_;
        debtAsset = debtAsset_;
    }

    function borrow(uint256 amount) external {
        uint32[] memory windows = new uint32[](2);
        windows[0] = 1800;
        windows[1] = 0;
        (int56[] memory cumulativeTicks,) = pool.observe(windows);
        uint256 twapValue = collateralBalance[msg.sender] * uint256(uint56(cumulativeTicks[1] - cumulativeTicks[0])) / 1800;
        uint256 borrowLimit = twapValue / 2;
        require(debt[msg.sender] + amount <= borrowLimit, "limit");
        debt[msg.sender] += amount;
        debtAsset.transfer(msg.sender, amount);
    }
}
