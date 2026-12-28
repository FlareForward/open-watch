// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract NonceRatchet {
    mapping(address => uint256) public nonces;
    mapping(address => uint256) public peak;
    mapping(address => uint256) public credit;

    function useNonce(address user) external {
        nonces[user] += 1;
    }

    function settle(address user, uint256 old) external {
        uint256 r = nonces[user];
        if (r <= peak[user]) return;
        peak[user] = r;
        credit[user] += (peak[user] - old) * 2;
    }
}
