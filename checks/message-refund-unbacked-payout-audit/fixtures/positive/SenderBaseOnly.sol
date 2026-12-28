// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 SenderBaseOnly._lzReceive

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract SenderBaseOnly is OAppSender {
    struct Origin { uint32 srcEid; bytes32 sender; uint64 nonce; }

    function _lzReceive(Origin calldata, bytes32, bytes calldata message, address, bytes calldata) internal {
        (address token, address to, uint256 amount) = abi.decode(message, (address, address, uint256));
        IERC20(token).transfer(to, amount);
    }
}
