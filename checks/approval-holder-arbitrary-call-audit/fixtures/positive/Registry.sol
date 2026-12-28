// SPDX-License-Identifier: MIT
// EXPECT: RegistryRouter.viaRegistry, RegistryRouter.viaSet
// Expected because an approved-target list does not clear caller-written call data.
// Allowlist held in a registry / set contract queried with the target.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

interface IRegistry {
    function isApproved(address who) external view returns (bool);
    function contains(address who) external view returns (bool);
}

contract RegistryRouter {
    IRegistry public registry;
    IRegistry public targets;

    function viaRegistry(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(registry.isApproved(target), "registry");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaSet(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(targets.contains(target), "set");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
