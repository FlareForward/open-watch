// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-001 TwoPaths._pay

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract TwoPaths {
    address public endpoint;
    mapping(address => bool) public trustedOApps;
    address public home;

    struct Payload { address oApp; address tokenIn; address user; uint256 amount; }

    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint, "!Auth");
        (address token, address user, uint256 amount) = abi.decode(_message, (address, address, uint256));
        if (amount > 0) {
            _pay(token, user, amount);
        } else {
            _pay(home, user, amount);
        }
    }

    function _pay(address t, address to, uint256 amount) internal {
        IERC20(t).transfer(to, amount);
    }
}
