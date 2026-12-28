// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library SelectLarger {
    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}

interface IObservationD {
    function sample() external view returns (uint256);
}

contract ExtensionMaxAccrual {
    using SelectLarger for uint256;
    IObservationD public source;
    uint256 public crest = 1e18;
    mapping(address => uint256) public lots;
    mapping(address => uint256) public accrued;

    function checkpoint(address user, uint256 beforeValue) external {
        uint256 fresh = source.sample();
        crest = fresh.max(crest);
        uint256 gain = lots[user] * crest / 1e18 - lots[user] * beforeValue / 1e18;
        accrued[user] += gain;
    }
}
