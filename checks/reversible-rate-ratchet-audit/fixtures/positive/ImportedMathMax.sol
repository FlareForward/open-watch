// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import "@openzeppelin/contracts/utils/math/Math.sol";

interface IImportedProbe { function sample() external view returns (uint256); }

contract ImportedMathMax {
    IImportedProbe public probe;
    uint256 public checkpoint = 1e18;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function settle(address user, uint256 oldValue) external {
        uint256 observed = probe.sample();
        checkpoint = Math.max(checkpoint, observed);
        credit[user] += (checkpoint - oldValue) * units[user] / 1e18;
    }
}
