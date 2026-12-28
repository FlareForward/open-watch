// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
interface ISource { function quote(address token) external view returns (uint256); }
// Mean of sources, no minimum source count, no cross-source divergence bound, no collateral depth cap.
contract AggMean {
    ISource[] public sources;
    mapping(address => uint256) public collateralFactor;
    function price(address token) public view returns (uint256 sum) {
        for (uint256 i; i < sources.length; i++) sum += sources[i].quote(token);
        sum = sum / sources.length;
    }
    function borrowCapacity(address token, uint256 amt) external view returns (uint256) {
        return amt * price(token) / 1e18 * collateralFactor[token] / 1e18;
    }
}
