// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract OverwrittenAmount {
    address public endpoint;
    mapping(address => bool) public trustedOApps;
    IERC20 public asset;
    address public treasury;
    uint256 public fee;
    event Seen(uint256 a);

    struct Payload { address oApp; address tokenIn; address user; uint256 amount; }

    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint, "!Auth");
        uint256 amount = abi.decode(_message, (uint256));
        emit Seen(amount);
        amount = fee;
        asset.transfer(treasury, amount);
    }
}
