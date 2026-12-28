// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract PeerCompare {
    struct Origin { uint32 srcEid; bytes32 sender; uint64 nonce; }
    address public endpoint;
    mapping(uint32 => bytes32) public peers;

    function lzReceive(Origin calldata origin, bytes32 guid, bytes calldata message, address, bytes calldata) external {
        require(msg.sender == endpoint);
        require(peers[origin.srcEid] == origin.sender);
        _lzReceive(origin, guid, message);
    }

    function _lzReceive(Origin calldata, bytes32, bytes calldata message) internal {
        (address token, address to, uint256 amount) = abi.decode(message, (address, address, uint256));
        IERC20(token).transfer(to, amount);
    }
}
