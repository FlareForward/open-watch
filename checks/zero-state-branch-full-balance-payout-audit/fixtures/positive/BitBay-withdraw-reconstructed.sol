// SPDX-License-Identifier: MIT
// RECONSTRUCTED from the _withdraw excerpt in DeFiHackLabs BitBay_exp.sol
// (verified-source lines 693-701 per its author). The proportional branch is a stand-in.
pragma solidity ^0.8.24;

interface IBitBayAsset {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address recipient, uint256 amount) external returns (bool);
}

contract BitBayVaultReconstructed {
    IBitBayAsset public DAI;
    IBitBayAsset public USDC;
    uint128 public liquidity;
    uint256 public totalShares;
    mapping(address => uint256) public shares;

    function withdraw(uint256 shareAmount) external {
        shares[msg.sender] -= shareAmount;
        totalShares -= shareAmount;
        _withdraw(shareAmount, msg.sender);
    }

    function _withdraw(uint256 shareAmount, address recipient) internal {
        if (liquidity == 0) {
            uint256 daiBal = DAI.balanceOf(address(this));
            uint256 usdcBal = USDC.balanceOf(address(this));
            if (daiBal > 0) DAI.transfer(recipient, daiBal);
            if (usdcBal > 0) USDC.transfer(recipient, usdcBal);
            return;
        }
        uint256 part = uint256(liquidity) * shareAmount / (totalShares + shareAmount);
        liquidity -= uint128(part);
        DAI.transfer(recipient, part);
        USDC.transfer(recipient, part);
    }
}
