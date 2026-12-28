// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import "@openzeppelin/contracts/utils/math/Math.sol";

interface IMaxImportedFeed { function ratio() external view returns (uint256); }

contract MaxResultImported {
    IMaxImportedFeed public feed;
    uint256 public stored = 1e18;
    uint256 public reward;

    function update() external {
        uint256 live = feed.ratio();
        uint256 selected = Math.max(live, stored);
        reward += selected - stored;
        stored = selected;
    }
}
