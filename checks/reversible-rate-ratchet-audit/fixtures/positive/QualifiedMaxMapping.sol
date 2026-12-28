// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library LargerValue {
    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}

interface IQualifiedObservation {
    function quote(address asset) external view returns (uint256);
}

contract QualifiedMaxMapping {
    IQualifiedObservation public provider;
    mapping(address => uint256) public peak;
    mapping(address => uint256) public holdings;
    mapping(address => uint256) public payout;

    function settle(address asset, address user, uint256 old) external {
        uint256 r = provider.quote(asset);
        peak[asset] = LargerValue.max(r, peak[asset]);
        payout[user] += (peak[asset] - old) * holdings[user] / 1e18;
    }
}
