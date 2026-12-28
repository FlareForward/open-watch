// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

interface IRelaxedProbe { function sample() external view returns (uint256); }

contract PragmaRelaxed {
    IRelaxedProbe public probe;
    uint256 public checkpoint = 1e18;
    uint256 public units;
    uint256 public credit;

    function settle() external {
        uint256 oldValue = checkpoint;
        uint256 observed = probe.sample();
        checkpoint = observed > checkpoint ? observed : checkpoint;
        credit += (checkpoint - oldValue) * units / 1e18;
    }
}
