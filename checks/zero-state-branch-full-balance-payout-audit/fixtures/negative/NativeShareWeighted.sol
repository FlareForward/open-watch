// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract NativeShareWeighted {
    uint256 public liquidity;
    uint256 public totalShares;

    receive() external payable {}

    function withdraw(uint256 shares, address payable recipient) external {
        if (liquidity == 0) {
            recipient.transfer(address(this).balance * shares / totalShares);
            return;
        }
        recipient.transfer(shares);
    }
}
