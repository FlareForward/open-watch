// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 DeltaPlusClaim.lzCompose

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract DeltaPlusClaim {
    address public endpoint;
    uint256 public reserved;

    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint);
        (address tok, uint256 amt, address to) = abi.decode(_message, (address, uint256, address));
        require(amt <= IERC20(tok).balanceOf(address(this)) + amt - reserved);
        IERC20(tok).transfer(to, amt);
    }
}
