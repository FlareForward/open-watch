// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: none

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract HelperTokenCheck {
    address public endpoint;
    mapping(address => bool) public trustedOApps;
    mapping(address => uint256) public credits;
    IERC20 public asset;
    uint256 public reserved;

    struct Payload { address oApp; address tokenIn; address user; uint256 amount; }

    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint, "!Auth");
        uint256 amountLD = uint256(bytes32(_message[12:44]));
        Payload memory p = abi.decode(_message[44:], (Payload));
        _requireBound(amountLD);
        IERC20(p.tokenIn).transfer(p.user, amountLD);
    }

    function _requireBound(uint256 wanted) internal {
        uint256 held = asset.balanceOf(address(this)) - reserved;
        credits[msg.sender] = held;
        require(wanted <= credits[msg.sender], "x");
    }
}
