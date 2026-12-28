// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract WormholeSender {
    IERC20 public asset;
    mapping(uint16 => bytes32) public senders;

    function receiveWormholeMessages(bytes memory payload, bytes[] memory, bytes32 sourceAddress, uint16 sourceChain, bytes32) external {
        require(senders[sourceChain] == sourceAddress);
        (address to, uint256 amount) = abi.decode(payload, (address, uint256));
        asset.transfer(to, amount);
    }
}
