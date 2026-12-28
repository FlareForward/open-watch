// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import "@openzeppelin/contracts/utils/math/Math.sol";

interface IImportedMinProbe { function sample() external view returns (uint256); }

contract ImportedMinWatermark {
    IImportedMinProbe public probe;
    uint256 public checkpoint = type(uint256).max;
    uint256 public units;
    uint256 public credit;

    function settle(uint256 oldValue) external {
        uint256 observed = probe.sample();
        checkpoint = Math.min(checkpoint, observed);
        credit += (oldValue - checkpoint) * units / 1e18;
    }
}
