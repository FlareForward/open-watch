// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract VulnerablePrimary {
    mapping(address => uint256) public receipts;

    function convert(
        uint256[] calldata requiredKeys,
        uint256[] calldata producedKeys,
        uint256 units
    ) external {
        int256 net;

        for (uint256 i = 0; i < requiredKeys.length; i++) {
            if (requiredKeys[i] != 0) {
                net++;
            }
        }

        for (uint256 j = 0; j < producedKeys.length; j++) {
            if (producedKeys[j] != 0) {
                net--;
            }
        }

        require(net == 0, "count mismatch");
        _mint(msg.sender, units);
    }

    function _mint(address account, uint256 units) internal {
        receipts[account] += units;
    }
}
