// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 SgOpenCaller.sgReceive

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract SgOpenCaller {
    address public router;
    IERC20 public asset;

    function sgReceive(uint16, bytes memory, uint256, address token, uint256 amountLD, bytes memory payload) external {
        address to = abi.decode(payload, (address));
        IERC20(token).transfer(to, amountLD);
    }
}
