// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IUnresolvedRate} from "./NotPresent.sol";

contract UnresolvedCastReceiver {
    address public endpoint;
    uint256 public level;
    uint256 public owed;
    uint256 public stake;

    function accrue() external {
        uint256 oldLevel = level;
        uint256 live = IUnresolvedRate(endpoint).read();
        if (live > level) level = live;
        owed += (level - oldLevel) * stake;
    }
}
