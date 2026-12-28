// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract CodeLengthReview {
    function first(address account) external view returns (bool) {
        return account.code.length == 0;
    }

    function second(address account) external view returns (bool) {
        return account.code.length > 0;
    }
}
