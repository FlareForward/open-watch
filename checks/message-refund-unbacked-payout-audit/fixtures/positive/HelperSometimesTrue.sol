// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 HelperSometimesTrue.lzCompose

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract HelperSometimesTrue {
    address public endpoint;
    mapping(address => bool) public apps;
    bool public open;

    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint);
        (address tok, uint256 amt, address to) = abi.decode(_message, (address, uint256, address));
        require(_isTrusted(_oApp));
        IERC20(tok).transfer(to, amt);
    }

    function _isTrusted(address a) internal view returns (bool) {
        if (open) return true;
        return apps[a];
    }
}
