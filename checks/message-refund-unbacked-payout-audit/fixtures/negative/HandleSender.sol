// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract HandleSender {
    IERC20 public asset;
    mapping(uint32 => bytes32) public routers;

    function handle(uint32 origin, bytes32 sender, bytes calldata body) external {
        require(routers[origin] == sender);
        (address to, uint256 amount) = abi.decode(body, (address, uint256));
        asset.transfer(to, amount);
    }
}
