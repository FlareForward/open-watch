// SPDX-License-Identifier: MIT
// EXPECT: SafeAddressRouter.run
// Expected because an approved-target list does not clear caller-written call data.
// Address.functionCall with an allowlist on its target argument.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

library Address {
    function functionCall(address target, bytes memory data) internal returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call(data);
        require(ok);
        return ret;
    }
}

contract SafeAddressRouter {
    mapping(address => bool) public allowedTargets;

    function pull(address token, uint256 amt) external {
        IERC20(token).transferFrom(msg.sender, address(this), amt);
    }

    function run(address target, bytes calldata data) external {
        require(allowedTargets[target], "target");
        Address.functionCall(target, data);
    }
}
