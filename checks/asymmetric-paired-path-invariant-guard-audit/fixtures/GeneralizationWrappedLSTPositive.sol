// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface LstRateRouter {
    function getQuote(address base, address quoteAsset, uint256 amount) external view returns (uint256);
}

contract GeneralizationWrappedLSTPositive {
    LstRateRouter public rateRouter;
    address public stakedGlimmer;
    address public nebulaReceipt;
    mapping(address => uint256) public nebulaCredits;
    uint256 public syntheticNebulaSupply;
    uint256 public constant TARGET_RATE = 1e18;

    function wrap(uint256 glimmerAmount) external {
        uint256 marketRate = rateRouter.getQuote(stakedGlimmer, nebulaReceipt, 1e18);
        require(marketRate >= 0.97e18 && marketRate <= 1.03e18, "lst out of range");

        uint256 mintedNebula = glimmerAmount * marketRate / 1e18;
        nebulaCredits[msg.sender] += mintedNebula;
        syntheticNebulaSupply += mintedNebula;
    }

    function unwrap(uint256 nebulaAmount) external {
        nebulaCredits[msg.sender] -= nebulaAmount;
        syntheticNebulaSupply -= nebulaAmount;
        uint256 glimmerOut = nebulaAmount * TARGET_RATE / 1e18;
        payable(msg.sender).transfer(glimmerOut);
    }
}
