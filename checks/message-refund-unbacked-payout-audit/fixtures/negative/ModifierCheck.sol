// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract ModifierCheck {
    address public endpoint;
    mapping(address => bool) public trustedOApps;

    struct Payload { address oApp; address tokenIn; address user; uint256 amount; }

    modifier onlyApp(address app) { require(trustedOApps[app], "x"); _; }

    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external onlyApp(_oApp) {
        (address token, address to, uint256 amount) = abi.decode(_message, (address, address, uint256));
        IERC20(token).transfer(to, amount);
    }
}
