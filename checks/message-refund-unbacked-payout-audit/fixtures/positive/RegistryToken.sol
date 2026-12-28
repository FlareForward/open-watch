// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
// EXPECT: MRU-002 RegistryToken.lzCompose

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IOFT { function token() external view returns (address); }

contract RegistryToken {
    address public endpoint;
    mapping(address => bool) public trustedOApps;
    IRegistry public registry;

    struct Payload { address oApp; address tokenIn; address user; uint256 amount; }

    function lzCompose(address _oApp, bytes32, bytes calldata _message, address, bytes calldata) external payable {
        require(msg.sender == endpoint, "!Auth");
        (uint256 id, address user, uint256 amount) = abi.decode(_message, (uint256, address, uint256));
        address token = registry.tokenOf(id);
        IERC20(token).transfer(user, amount);
    }
}
