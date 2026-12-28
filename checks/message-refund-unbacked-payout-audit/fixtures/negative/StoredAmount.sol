// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract StoredAmount {
    address public endpoint;
    mapping(address => bool) public trustedOApps;
    IERC20 public asset;
    mapping(bytes32 => address) public owner;
    mapping(bytes32 => uint256) public pending;

    struct Payload { address oApp; address tokenIn; address user; uint256 amount; }

    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint, "!Auth");
        bytes32 id = abi.decode(_message, (bytes32));
        address user = owner[id];
        uint256 amount = pending[id];
        asset.transfer(user, amount);
    }
}
