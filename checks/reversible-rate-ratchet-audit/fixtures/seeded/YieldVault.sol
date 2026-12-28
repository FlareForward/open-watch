// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Reconstructed only from the Pashov Pare M-01 prose; this is not the real Pare source.
interface IReconstructedAdapter {
    function measure() external view returns (uint256);
}

contract YieldVault {
    IReconstructedAdapter public adapter;
    uint256 public conversionCheckpoint = 1e18;
    mapping(address => uint256) public ytUnits;
    mapping(address => uint256) public ytCredit;

    function _observe() internal returns (uint256 current) {
        uint256 sampled = adapter.measure();
        current = sampled >= conversionCheckpoint ? sampled : conversionCheckpoint;
        conversionCheckpoint = current;
    }

    function _accrue(address holder) internal {
        uint256 previous = conversionCheckpoint;
        uint256 current = _observe();
        uint256 earned = (current - previous) * ytUnits[holder] / 1e18;
        ytCredit[holder] += earned;
    }
}
