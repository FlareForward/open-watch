// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SplitBookHybridDesync {
    uint256 public constant slab = 1 ether;
    mapping(address => uint256) public units;
    mapping(uint256 => address) internal holderOfSerial;
    mapping(address => uint256[]) internal serialsByWallet;
    mapping(uint256 => uint256) internal serialOffset;
    uint256 internal freshSerial = 500;
    uint256[] internal freeSerials;

    function awardUnits(address account, uint256 amount) external {
        units[account] += amount;
    }

    function borrowAgainstSerial(uint256 serial) external {
        require(holderOfSerial[serial] == msg.sender, "holder");
        require(serialOffset[serial] < serialsByWallet[msg.sender].length, "slot");
        units[msg.sender] += slab;
    }

    function releaseSerial(uint256 serial) external {
        require(holderOfSerial[serial] == msg.sender, "holder");
        uint256 last = serialsByWallet[msg.sender].length - 1;
        serialsByWallet[msg.sender][serialOffset[serial]] = serialsByWallet[msg.sender][last];
        serialsByWallet[msg.sender].pop();
        delete holderOfSerial[serial];
        freeSerials.push(serial);
    }

    function seedSerial(address account) external {
        uint256 serial;
        if (freeSerials.length == 0) {
            serial = freshSerial++;
        } else {
            serial = freeSerials[freeSerials.length - 1];
            freeSerials.pop();
        }
        holderOfSerial[serial] = account;
        serialOffset[serial] = serialsByWallet[account].length;
        serialsByWallet[account].push(serial);
        units[account] += slab;
    }
}
