// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract ConnextSender {
    IERC20 public asset;
    address public home;

    function xReceive(bytes32, uint256, address, address originSender, uint32, bytes memory callData) external {
        require(originSender == home);
        (address token, address to, uint256 amount) = abi.decode(callData, (address, address, uint256));
        IERC20(token).transfer(to, amount);
    }
}
