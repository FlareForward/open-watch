// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 AxelarExternalOpen.executeWithToken

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract AxelarExternalOpen {
    function executeWithToken(bytes32, string calldata, string calldata, bytes calldata payload, string calldata, uint256) external {
        (address token, address to, uint256 amount) = abi.decode(payload, (address, address, uint256));
        IERC20(token).transfer(to, amount);
    }
}
