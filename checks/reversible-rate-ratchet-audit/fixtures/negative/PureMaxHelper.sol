// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract PureMaxHelper {
    function choose(uint256 a, uint256 b, uint256 old, uint256 weight)
        external
        pure
        returns (uint256)
    {
        uint256 selected = _max(a, b);
        return (selected - old) * weight;
    }

    function _max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}
