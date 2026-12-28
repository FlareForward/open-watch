// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract AxelarGatewayValues {
    IERC20 public asset;

    function _executeWithToken(string calldata, string calldata, bytes calldata payload, string calldata, uint256 amount) internal {
        address to = abi.decode(payload, (address));
        asset.transfer(to, amount);
    }
}
