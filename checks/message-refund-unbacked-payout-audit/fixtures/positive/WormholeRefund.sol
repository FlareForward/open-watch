// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 WormholeRefund.receiveWormholeMessages

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract WormholeRefund {
    address public relayer;

    function receiveWormholeMessages(bytes memory payload, bytes[] memory, bytes32 sourceAddress, uint16, bytes32) public payable {
        require(msg.sender == relayer);
        (address token, address to, uint256 amount) = abi.decode(payload, (address, address, uint256));
        IERC20(token).transfer(to, amount);
    }
}
