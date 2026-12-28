// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract PullFromUser {
    address public endpoint;
    mapping(address => bool) public trustedOApps;

    struct Payload { address oApp; address tokenIn; address user; uint256 amount; }

    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint, "!Auth");
        (address token, address from, uint256 amount) = abi.decode(_message, (address, address, uint256));
        IERC20(token).transferFrom(from, address(this), amount);
        SafeERC20.safeTransferFrom(IERC20(token), from, address(this), amount);
    }
}
