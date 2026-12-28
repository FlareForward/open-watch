// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract ConnextAssets {
    function xReceive(bytes32, uint256 _amount, address _asset, address, uint32, bytes memory _callData) external returns (bytes memory) {
        address to = abi.decode(_callData, (address));
        IERC20(_asset).transfer(to, _amount);
    }
}
