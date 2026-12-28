// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ControlC_SeenVisitedDuplicateGuard {
    mapping(uint256 => bool) private seen;
    mapping(address => uint256) public receipts;

    function guarded(
        uint256[] calldata firstKeys,
        uint256[] calldata secondKeys,
        uint256 units
    ) external {
        int256 net;

        for (uint256 i = 0; i < firstKeys.length; i++) {
            uint256 key = firstKeys[i];
            require(!seen[key], "duplicate first key");
            seen[key] = true;
            net++;
        }

        for (uint256 j = 0; j < secondKeys.length; j++) {
            uint256 key = secondKeys[j];
            require(seen[key], "unknown second key");
            seen[key] = false;
            net--;
        }

        require(net == 0, "count mismatch");
        _mint(msg.sender, units);
    }

    function _mint(address account, uint256 units) internal {
        receipts[account] += units;
    }
}
