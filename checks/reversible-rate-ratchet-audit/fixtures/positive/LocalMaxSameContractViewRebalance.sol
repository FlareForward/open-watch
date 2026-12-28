// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract LocalMaxSameContractView {
    uint256 public assets = 1e18;
    uint256 public shares = 1e18;
    uint256 public mark = 1e18;
    mapping(address => uint256) public position;
    mapping(address => uint256) public credit;

    function rebalance(uint256 nextAssets, uint256 nextShares) external {
        assets = nextAssets;
        shares = nextShares;
    }

    function quote() public view returns (uint256) {
        return assets * 1e18 / shares;
    }

    function settle(address user, uint256 old) external {
        uint256 r = quote();
        mark = _max(r, mark);
        credit[user] += (mark - old) * position[user] / 1e18;
    }

    function _max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}
