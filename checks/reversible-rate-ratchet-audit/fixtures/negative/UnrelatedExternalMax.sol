// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IUnrelatedProbeTwo { function sample() external view returns (uint256); }

contract UnrelatedExternalMax {
    IUnrelatedProbeTwo public probe;
    uint256 public checkpoint;
    uint256 public observations;

    function choose(uint256 left, uint256 right) internal pure returns (uint256) {
        return left > right ? left : right;
    }

    function observe() external {
        uint256 supplied = probe.sample();
        checkpoint = choose(supplied, checkpoint);
        observations += 1;
    }
}
