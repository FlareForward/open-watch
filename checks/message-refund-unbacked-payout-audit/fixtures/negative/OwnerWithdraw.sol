// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract OwnerWithdraw {
    address public endpoint;
    mapping(address => bool) public trustedOApps;
    address public owner;

    struct Payload { address oApp; address tokenIn; address user; uint256 amount; }

    modifier onlyOwner() { require(msg.sender == owner); _; }

    function withdraw(address token, uint256 amount) external onlyOwner {
        IERC20(token).transfer(owner, amount);
    }
}
