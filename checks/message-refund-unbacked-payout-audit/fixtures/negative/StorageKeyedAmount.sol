// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract StorageKeyedAmount {
    address public endpoint;
    mapping(address => bool) public trustedOApps;
    IERC20 public asset;
    struct Config { uint256 amount; }
    Config public config;
    event Claimed(uint256 a);
    mapping(bytes32 => uint256) public pending;

    struct Payload { address oApp; address tokenIn; address user; uint256 amount; }

    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint, "!Auth");
        (bytes32 id, address user) = abi.decode(_message, (bytes32, address));
        uint256 amount = abi.decode(_message[64:], (uint256));
        emit Claimed(amount);
        asset.transfer(user, pending[id]);
        asset.transfer(user, config.amount);
    }
}
