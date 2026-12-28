// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 ElseBranch.lzCompose

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract ElseBranch {
    address public endpoint;
    mapping(address => bool) public trustedOApps;
    uint256 public count;

    struct Payload { address oApp; address tokenIn; address user; uint256 amount; }

    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint, "!Auth");
        uint256 amountLD = uint256(bytes32(_message[12:44]));
        Payload memory p = abi.decode(_message[44:], (Payload));
        if (trustedOApps[_oApp]) {
            count += 1;
        } else {
            IERC20(p.tokenIn).transfer(p.user, amountLD);
        }
    }
}
