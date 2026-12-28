// SPDX-License-Identifier: MIT
// EXPECT: OtherRouter.swap, OtherRouter.viaModifier, OtherRouter.viaHelper, OtherRouter.viaSelectorHelperWrongArg
// Guards (inline, modifier argument, void helper argument, selector helper argument) that constrain something other than the call.
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract OtherRouter {
    mapping(address => bool) public allowedTokens;

    modifier onlyAllowed(address t) {
        require(allowedTokens[t], "token");
        _;
    }

    function _validate(address t) internal view {
        require(allowedTokens[t], "token");
    }

    function _validateSel(bytes calldata d) internal pure {
        bytes4 sel = bytes4(d);
        require(sel != IERC20.transferFrom.selector && sel != IERC20.approve.selector, "selector");
    }

    function swap(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        require(allowedTokens[tokenIn], "token");
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaModifier(address tokenIn, uint256 amountIn, address target, bytes calldata data) external onlyAllowed(tokenIn) {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaHelper(address tokenIn, uint256 amountIn, address target, bytes calldata data) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        _validate(tokenIn);
        (bool ok, ) = target.call(data);
        require(ok);
    }

    function viaSelectorHelperWrongArg(address tokenIn, uint256 amountIn, address target, bytes calldata data, bytes calldata extra) external {
        IERC20(tokenIn).transferFrom(msg.sender, address(this), amountIn);
        _validateSel(extra);
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
