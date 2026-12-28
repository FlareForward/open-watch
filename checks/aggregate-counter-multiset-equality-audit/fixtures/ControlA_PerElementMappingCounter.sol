// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ControlA_PerElementMappingCounter {
    mapping(uint256 => uint256) private occurrenceCounts;
    mapping(address => uint256) public receipts;

    function reconcile(
        uint256[] calldata leftItems,
        uint256[] calldata rightItems,
        uint256 units
    ) external {
        int256 net;

        for (uint256 i = 0; i < leftItems.length; i++) {
            uint256 item = leftItems[i];
            occurrenceCounts[item] += 1;
            net++;
        }

        for (uint256 j = 0; j < rightItems.length; j++) {
            uint256 item = rightItems[j];
            require(occurrenceCounts[item] > 0, "missing item");
            occurrenceCounts[item] -= 1;
            net--;
        }

        require(net == 0, "count mismatch");

        for (uint256 k = 0; k < leftItems.length; k++) {
            require(occurrenceCounts[leftItems[k]] == 0, "leftover item");
        }

        _mint(msg.sender, units);
    }

    function _mint(address account, uint256 units) internal {
        receipts[account] += units;
    }
}
