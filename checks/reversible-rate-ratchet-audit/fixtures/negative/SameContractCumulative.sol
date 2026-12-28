// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SameContractCumulative {
    uint256 public emitted;
    uint256 public record;
    mapping(address => uint256) public units;
    mapping(address => uint256) public credit;

    function append(uint256 amount) external {
        emitted += amount;
    }

    function cumulative() public view returns (uint256) {
        return emitted;
    }

    function settle(address user, uint256 prior) external {
        uint256 fresh = cumulative();
        record = max(fresh, record);
        credit[user] += (record - prior) * units[user];
    }

    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}
