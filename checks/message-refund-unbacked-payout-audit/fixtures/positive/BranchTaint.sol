// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-002 BranchTaint.lzCompose

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract BranchTaint {
    address public endpoint;
    IERC20 public asset;
    uint256 public fee;

    function lzCompose(address, bytes32, bytes calldata _message, address, bytes calldata) external {
        require(msg.sender == endpoint);
        (address user, uint256 claimed, bool full) = abi.decode(_message, (address, uint256, bool));
        uint256 amount = fee;
        if (full) {
            amount = claimed;
        }
        asset.transfer(user, amount);
    }
}
