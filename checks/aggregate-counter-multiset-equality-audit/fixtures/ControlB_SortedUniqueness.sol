// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ControlB_SortedUniqueness {
    mapping(address => uint256) public receipts;

    function reconcileSorted(
        uint256[] calldata leftItems,
        uint256[] calldata rightItems,
        uint256 units
    ) external {
        require(leftItems.length == rightItems.length, "length mismatch");
        int256 net;

        for (uint256 i = 0; i < leftItems.length; i++) {
            if (i > 0) {
                require(leftItems[i] > leftItems[i - 1], "left order");
            }
            net++;
        }

        for (uint256 j = 0; j < rightItems.length; j++) {
            if (j > 0) {
                require(rightItems[j] > rightItems[j - 1], "right order");
            }
            net--;
        }

        for (uint256 k = 0; k < leftItems.length; k++) {
            require(leftItems[k] == rightItems[k], "item mismatch");
        }

        require(net == 0, "count mismatch");
        _mint(msg.sender, units);
    }

    function _mint(address account, uint256 units) internal {
        receipts[account] += units;
    }
}
