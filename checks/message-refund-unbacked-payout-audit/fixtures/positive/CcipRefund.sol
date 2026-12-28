// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 CcipRefund._ccipReceive

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract CcipRefund {
    struct EVMTokenAmount { address token; uint256 amount; }
    struct Any2EVMMessage { bytes32 messageId; uint64 sourceChainSelector; bytes sender; bytes data; EVMTokenAmount[] destTokenAmounts; }
    address public router;
    mapping(uint64 => bool) public supportedChains;

    function ccipReceive(Any2EVMMessage calldata message) external {
        require(msg.sender == router);
        _ccipReceive(message);
    }

    function _ccipReceive(Any2EVMMessage calldata message) internal {
        require(supportedChains[message.sourceChainSelector], "chain");
        (address token, address to, uint256 amount) = abi.decode(message.data, (address, address, uint256));
        IERC20(token).transfer(to, amount);
    }
}
