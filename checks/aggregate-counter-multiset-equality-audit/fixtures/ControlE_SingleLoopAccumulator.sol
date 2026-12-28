// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ControlE_SingleLoopAccumulator {
    mapping(address => uint256) public receipts;

    function countOneSide(uint256[] calldata items, uint256 units) external {
        uint256 total;

        for (uint256 i = 0; i < items.length; i++) {
            if (items[i] != 0) {
                total++;
            }
        }

        require(total <= items.length, "impossible total");
        _mint(msg.sender, units);
    }

    function _mint(address account, uint256 units) internal {
        receipts[account] += units;
    }
}
