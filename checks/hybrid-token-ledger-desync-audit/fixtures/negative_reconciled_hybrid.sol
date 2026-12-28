// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract BalancedHybridMirror {
    uint256 public constant quantum = 1 ether;
    mapping(address => uint256) public credits;
    mapping(uint256 => address) internal serialHolder;
    mapping(address => uint256[]) internal walletSerials;
    mapping(uint256 => uint256) internal serialSlot;
    uint256 internal nextSerial = 100;
    uint256[] internal retiredSerials;

    function grantCredits(address account, uint256 amount) external {
        uint256 beforeCredits = credits[account];
        credits[account] += amount;
        _alignSerialCount(account, beforeCredits, credits[account]);
    }

    function moveCredits(address receiver, uint256 amount) external returns (bool) {
        uint256 senderBefore = credits[msg.sender];
        uint256 receiverBefore = credits[receiver];
        credits[msg.sender] -= amount;
        credits[receiver] += amount;
        _alignSerialCount(msg.sender, senderBefore, credits[msg.sender]);
        _alignSerialCount(receiver, receiverBefore, credits[receiver]);
        return true;
    }

    function verifySerial(uint256 serial) external view returns (bool) {
        return serialHolder[serial] == msg.sender && walletSerials[msg.sender][serialSlot[serial]] == serial;
    }

    function _alignSerialCount(address account, uint256 oldCredits, uint256 newCredits) internal {
        uint256 oldWhole = oldCredits / quantum;
        uint256 newWhole = newCredits / quantum;
        if (newWhole > oldWhole) {
            for (uint256 cursor = oldWhole; cursor < newWhole; cursor++) {
                _issueSerial(account);
            }
        } else if (oldWhole > newWhole) {
            for (uint256 cursor = newWhole; cursor < oldWhole; cursor++) {
                _retireLastSerial(account);
            }
        }
    }

    function _issueSerial(address account) internal {
        uint256 serial;
        if (retiredSerials.length == 0) {
            serial = nextSerial++;
        } else {
            serial = retiredSerials[retiredSerials.length - 1];
            retiredSerials.pop();
        }
        serialHolder[serial] = account;
        serialSlot[serial] = walletSerials[account].length;
        walletSerials[account].push(serial);
    }

    function _retireLastSerial(address account) internal {
        uint256 last = walletSerials[account].length - 1;
        uint256 serial = walletSerials[account][last];
        walletSerials[account].pop();
        delete serialSlot[serial];
        delete serialHolder[serial];
        retiredSerials.push(serial);
    }
}
