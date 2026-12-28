// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract NonblockingHook is NonblockingLzApp {
    function _nonblockingLzReceive(uint16, bytes memory, uint64, bytes memory message) internal override {
        (address to, uint256 amount) = abi.decode(message, (address, uint256));
        payable(to).transfer(amount);
    }
}
