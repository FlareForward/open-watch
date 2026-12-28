// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Tiny} from "@tiny/Tiny.sol";

contract UsesTiny {
    function quote(uint256 value) external pure returns (uint256) {
        return Tiny.twice(value);
    }
}
