// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IMaxStructFeed { function inspect() external view returns (uint256); }

contract MaxResultStruct {
    struct Book { uint256 level; uint256 paid; }
    IMaxStructFeed public feed;
    Book internal book;

    function max(uint256 x, uint256 y) internal pure returns (uint256) {
        return x >= y ? x : y;
    }

    function update() external {
        uint256 fresh = feed.inspect();
        uint256 chosen = max(fresh, book.level);
        book.paid += chosen - book.level;
        book.level = chosen;
    }
}
