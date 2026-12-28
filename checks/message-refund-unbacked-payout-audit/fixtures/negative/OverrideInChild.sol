// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

abstract contract HookBase {
    address public endpoint;
    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint, "!Auth");
        (address token, address to, uint256 amount) = abi.decode(_message, (address, address, uint256));
        _check(_oApp);
        IERC20(token).transfer(to, amount);
    }

    function _check(address app) internal view virtual {}
}

contract OverrideInChild is HookBase {
    mapping(address => bool) public apps;

    function _check(address app) internal view override {
        require(apps[app], "x");
    }
}
