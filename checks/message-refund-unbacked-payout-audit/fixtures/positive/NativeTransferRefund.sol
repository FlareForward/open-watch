// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 NativeTransferRefund.handle

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract NativeTransferRefund {
    address public mailbox;

    function handle(uint32 origin, bytes32 sender, bytes calldata body) external payable {
        require(msg.sender == mailbox);
        (address user, uint256 amount) = abi.decode(body, (address, uint256));
        payable(user).transfer(amount);
    }
}
