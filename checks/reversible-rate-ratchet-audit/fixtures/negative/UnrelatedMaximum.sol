// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IUnrelatedView {
    function inspect() external view returns (uint256);
}

contract UnrelatedMaximum {
    IUnrelatedView public source;
    uint256 public record;
    uint256 public observations;

    function sample() external {
        uint256 latest = source.inspect();
        record = max(latest, record);
        observations += 1;
    }

    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}
