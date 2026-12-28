// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract CcipDelivered {
    struct EVMTokenAmount { address token; uint256 amount; }
    struct Any2EVMMessage { bytes32 messageId; uint64 sourceChainSelector; bytes sender; bytes data; EVMTokenAmount[] destTokenAmounts; }

    function _ccipReceive(Any2EVMMessage calldata message) internal {
        address to = abi.decode(message.data, (address));
        address token = message.destTokenAmounts[0].token;
        IERC20(token).transfer(to, message.destTokenAmounts[0].amount);
    }
}
