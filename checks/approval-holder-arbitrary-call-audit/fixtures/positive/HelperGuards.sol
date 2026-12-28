// SPDX-License-Identifier: MIT
// EXPECT: HelperRouter.viaHelper, HelperRouter.viaModifier, HelperRouter.viaInline
// Expected because an approved-target list does not clear caller-written call data.
// Guards in a void helper, a selector helper, a modifier applied with the target, and an inline return-helper.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract HelperRouter {
    mapping(address => bool) public allowedTargets;

    modifier onlyAllowed(address t) {
        require(allowedTargets[t], "target");
        _;
    }

    function _validate(address t, bytes calldata d) internal view {
        d;
        require(allowedTargets[t], "target");
    }

    function _validateSelector(bytes calldata d) internal pure {
        bytes4 sel = bytes4(d);
        require(sel != IERC20.transferFrom.selector && sel != IERC20.approve.selector, "selector");
    }

    function _isAllowed(address t) internal view returns (bool) {
        return allowedTargets[t];
    }

    function viaHelper(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        _validate(target, data);
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaSelectorHelper(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        _validateSelector(data);
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaModifier(address tokenIn, uint256 amountIn, address target, bytes calldata data) external onlyAllowed(target) {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaInline(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(_isAllowed(target), "target");
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
