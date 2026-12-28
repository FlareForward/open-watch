// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract CcipStructToHelper {
    struct Any2EVMMessage { bytes32 messageId; uint64 sourceChainSelector; bytes sender; bytes data; }
    bytes32 public remoteHash;

    function _ccipReceive(Any2EVMMessage calldata message) internal {
        _verify(message);
        (address token, address to, uint256 amount) = abi.decode(message.data, (address, address, uint256));
        IERC20(token).transfer(to, amount);
    }

    function _verify(Any2EVMMessage calldata m) internal view {
        require(keccak256(m.sender) == remoteHash, "sender");
    }
}
